# RFC-0002 — Identity: `did:key` keys and rotatable `did:warded` identities

| | |
|---|---|
| Status | Draft (normative for milestones M1 to M6 and M2b) |
| Protocol version | `warded/0.8` (pre-release). The `did:key` rules (§2.1, §3.1) are unchanged since `warded/0.1`; `did:warded` and key events are new in `warded/0.6` and unchanged in `warded/0.7` and `warded/0.8`. Key events carry no `spec` member (§5.8). See §12. |
| License | CC-BY-4.0 (see `spec/LICENSE`) |
| Related | RFC-0006 (encodings, hashing, signatures, domain tags), RFC-0004 (agreements, validation algorithm), RFC-0003 (delegation, revocation), RFC-0005 (negotiation), RFC-0007 (resource requests), ADR-0004 (signature profile), ADR-0009 (identity rotation and recovery, decisions D1–D6), ADR-0010 (resource requests), ADR-0011 (agreement continuity) |

Key words as in RFC 2119 / RFC 8174.

## 1. Scope

An actor needs an identifier from which a verifier can establish, **without
any network, registry or clock**, which keys may sign for it. This document
defines two identifier forms:

- **`did:key`** (§2.1): an Ed25519 public key, using the W3C CCG `did:key`
  method restricted to Ed25519. The identifier *is* the key. It is
  **non-transferable**: it can never rotate, and its compromise cannot be
  expressed. It was the only form from `warded/0.1` to `warded/0.5`, and
  its rules are unchanged.
- **`did:warded`** (§2.2, new in `warded/0.6`, milestone M2b): a
  **rotatable identity**, self-certifying from its first key event. Its
  keys are established by **key events** (§5): an inception, then
  rotations, each signed and hash-linked to its parent, carried with the
  evidence. A `did:warded` identity separates one hot **op key**, which
  signs the identity's statements, from cold **rotation keys**, committed
  in advance by digest, a threshold of which signs each rotation.

This document also defines the validation of key events (§6), how a
signature made for a `did:warded` actor is judged against them (§7), an
entry point that verifies a list of key events on its own (§8), and what
these judgements do and do not establish (§9).

**Principle.** A signature for a `did:warded` actor is judged by two things
only: where its key sits in the key events presented with it, and what the
identity's rotation authority declared there. No declared time, clock,
resolver, witness or external log takes part. Every key judgement is
therefore **relative to the key events presented**, as the state of a
negotiation is relative to the events presented (RFC-0005 §17). Key events
that are themselves defective are INVALID, which depends only on the bytes.
A signature whose identity has missing key state, whose key is unknown or
declared compromised, or whose key was introduced after a fork does not
count, and the outcome is INDETERMINATE, never INVALID. There is one
exception, by design: the `revoked` list of a revocation status whose key
is in the issuer's presented chain keeps counting for the delegations that
the same key signed, even if that key was declared compromised, so it can
still make a delegation chain `E_REVOKED` (§7.4). Because which statuses
count follows the key events presented, withholding or adding authentic
key events can turn a result into INVALID `E_REVOKED`, or back (§9.3;
ADR-0009, confirmation 12).

Out of scope (ADR-0009 lists each deferred item and its milestone): witness
checkpoints and key-state freshness (M2b.1; the value `"fresh"` of
`key_revocation` is reserved for it), third-party time evidence, a
`did:warded` delegation audience or delegated signer, more than one op key
per state and statements signed by a threshold of keys, identities
delegated by an organisation, compaction of key event logs (required
before 1.0), a link from a `did:key` to a `did:warded`, key types other
than Ed25519, selective disclosure of key events, publication and
discovery of key events (transport), human-readable names, and network
resolution of any kind.

**Terms.**

- **Key event**: a signed inception or rotation (§5). The key events of
  one identity form its **key event log** (KEL).
- **Op key** (operational key): the one `did:key` named by `key` in a key
  event. It signs the identity's statements. It signs key events only to
  prove possession of itself (§5.7).
- **Rotation keys**: the keys committed by digest in the `next` member of
  a key event (§5.5). A threshold of them signs the next rotation. They
  never sign statements.
- **Key state**: what one key event establishes: its op key, its
  rotation-key commitments, and the compromise declarations and seals it
  carries.
- **Statement**: a consent (RFC-0004 §6), a delegation (RFC-0003 §4), a
  revocation status (RFC-0003 §5), a negotiation event (RFC-0005 §6) or a
  request (RFC-0007 §4), each signed under its own signature tag (RFC-0006
  §6.2). A request is always signed by its `did:key` issuer, so it is
  never judged against key events.
- **Presented key events**: the `key_events` of the bundle being verified
  (RFC-0004 §7, RFC-0005 §7.1, RFC-0007 §5.1), or of the key event log
  given to VerifyKeyEvents (§8).

## 2. Syntax

### 2.1 `did:key`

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

A valid identifier is exactly 56 characters long (enforced by §3.1 rule 1)
and starts with `did:key:z6Mk`. Every 34-byte string beginning `0xED 0x01`
encodes to exactly 47 base58btc digits (58^46 < 0xED01·2^256 and
2^272 < 58^47), so the length rule rejects no valid identifier and bounds
decoding work.

### 2.2 `did:warded`

```
did-warded = "did:warded:" 64( %x30-39 / %x61-66 )      ; lowercase hex
```

A `did:warded` identifier is exactly 75 characters long. Its 64 hex digits
are the lowercase hexadecimal encoding of

```
H("warded/v1/key-event-id", I)                         (RFC-0006 §5)
```

where `I` is the payload of the identity's inception (§5.2). They are
therefore exactly the hex part of the inception's `event_id` (§5.5):

```
identity(I) = "did:warded:" || lowercase-hex( H("warded/v1/key-event-id", I) )
```

The inception does not contain the identifier, so no placeholder is needed.

The identifier is **self-certifying**: only the inception whose hash it is
can establish it, so no one can attribute other initial keys or
commitments to it without a SHA-256 second preimage. The random `nonce` of
every key event (§5.4) makes two identities created with the same keys
distinct.

**Method note.** `did:warded` is written as a DID, but `warded/0.8`
defines no DID document, no registry and no network resolution.
"Resolving" a `did:warded` identifier means verifying, by §6 and §7, the
key events carried with the evidence. A DID document representation,
registration of the method name, and export to other methods (for example
`did:webvh`) are out of scope.

## 3. Validation

### 3.1 `did:key` (rules 1–6)

A string `s` is a **valid `did:key`** (called "valid M1 actor identifier"
under `warded/0.1` and "valid actor identifier" from `warded/0.2` to
`warded/0.5`; the definition is unchanged) if and only if:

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
Patterns follow RFC-0006 §4.0. Rules 1–4 are **syntax** rules. A violation
inside a protocol object is reported as `E_SCHEMA`. Rules 5–6 are **key
validity** rules, reported as `E_KEY` (RFC-0004 §8, RFC-0005 §9 and §6 of
this document fix when each is checked).

Rules 5–6 do not guarantee that `A` decodes to a curve point. A key that is
canonical but not a point makes every signature verification fail
(`E_SIGNATURE`); verifiers MUST NOT perform their own point decompression to
report it differently.

### 3.2 `did:warded` (rule W1)

A string `s` is a **valid `did:warded`** if and only if:

- **W1.** `s` matches `^did:warded:[0-9a-f]{64}$` (exactly 75 characters).

W1 is a **syntax** rule: a violation inside a protocol object is reported
as `E_SCHEMA`. There is no key validity rule for a `did:warded`, and no
rule checks that the identifier names an identity whose key events are
present: whether a signature counts for it is decided only by §7, against
the presented key events.

### 3.3 Actor identifiers and where each form is allowed

An **actor identifier** is a valid `did:key` or a valid `did:warded`. For a
member that accepts both forms, the **syntax rules** are satisfied by a
value that satisfies rules 1–4 or W1 (the prefixes `did:key:` and
`did:warded:` make the two forms disjoint); otherwise `E_SCHEMA`. The **key
validity rules** (rules 5–6) apply to `did:key` values only: a step that
checks them skips a `did:warded` value.

| Position | Forms allowed in `warded/0.8` | Defined in |
|---|---|---|
| agreement `participants[].actor`, `commitments[].by` | `did:key` or `did:warded` | RFC-0004 §4 |
| consent `participant` | `did:key` or `did:warded` | RFC-0004 §6.1 |
| delegation `issuer` | `did:key` or `did:warded` | RFC-0003 §4.1 |
| delegation `counterparties` and `servers` entries | `did:key` or `did:warded` (syntax only) | RFC-0003 §4.1 |
| delegation `audience` | `did:key` only | RFC-0003 §4.1 |
| revocation status `issuer` | `did:key` or `did:warded` | RFC-0003 §5.1 |
| negotiation `founders` entries, event `actor`, `invitee` | `did:key` or `did:warded` | RFC-0005 §5.1, §6.1, §6.2 |
| request `issuer` | `did:key` only | RFC-0007 §4.1 |
| request `server` | `did:key` or `did:warded` (syntax only) | RFC-0007 §4.1 |
| `signature.key` of every consent, delegation, revocation status, negotiation event and request; `key` of every signature of a key event | `did:key` only | RFC-0004 §6.2; RFC-0007 §4.2; §5.6 of this document |
| key event `key` and `compromised` entries | `did:key` only | §5.4 |
| key event `identity` | `did:warded` only | §5.4 |

A `did:warded` value in a position that accepts only `did:key`, and a
`did:key` value in the `identity` member of a key event, are `E_SCHEMA`.
`signature.key` names the physical key that signed. A delegation audience
stays a `did:key` in `warded/0.8` because VerifyChain compares audiences
with signer keys as strings (RFC-0003 §10); a `did:warded` audience, and
therefore a `did:warded` delegated signer, are deferred (ADR-0009).

Where a rule says "actor identifier (RFC-0002)", "syntax rules" or "key
validity rules", it refers to this section. Which rules are checked for
which member, and at which step, is fixed by RFC-0004 §8, RFC-0005 §9 and
§6 of this document (for example, `counterparties` entries are checked for
syntax only, RFC-0003 §4.1).

## 4. Comparison

Two actor identifiers denote the same actor if and only if they are equal
as strings. Because of rule 4 there is exactly one valid `did:key` string
per key, and because W1 allows only lowercase hex there is exactly one
valid `did:warded` string per inception.

A `did:key` and a `did:warded` never denote the same actor, even when the
`did:key` is the op key, or any other key, of the `did:warded` identity.
Two `did:warded` identities with the same keys but different inceptions
are different actors. In particular, a compromise declared in an
identity's key events (§5.3) never affects a `did:key` actor, even one
whose key is the declared key (§10).

Where a list of actor identifiers is sorted (RFC-0004 §3, RFC-0005 §4),
byte order applies, so every `did:key` sorts before every `did:warded`.

## 5. Key events

### 5.1 Overview

A `did:warded` identity starts with an **inception** (sequence 0), which
names the first op key and commits to the digests of n rotation keys and a
threshold m. Each **rotation** (sequence 1, 2, …) names its parent by
`event_id` in `prev`, is signed by at least m of the rotation keys its
parent committed, and establishes a new state: an op key (possibly the same
as before), fresh commitments, and optionally keys declared
**compromised** and statements **sealed**. A **terminal** rotation names no
op key and no commitments, and nothing can follow it. Key events carry no
timestamps (AN-007): their order is their position in the chain.

### 5.2 Inception

```json
{
  "type": "warded.key-event",
  "kind": "inception",
  "sequence": 0,
  "nonce": "kq83vEjRWeJCrze8SNFZ4A",
  "key": "did:key:z6Mk...alice-op-1",
  "next": {
    "threshold": 2,
    "digests": ["sha256:…", "sha256:…", "sha256:…"]
  }
}
```

### 5.3 Rotation

```json
{
  "type": "warded.key-event",
  "kind": "rotation",
  "identity": "did:warded:…",
  "sequence": 2,
  "prev": "sha256:…",
  "nonce": "3q2-7wAAAAAAAAAAAAAAAA",
  "key": "did:key:z6Mk...alice-op-3",
  "next": { "threshold": 2, "digests": ["sha256:…", "sha256:…", "sha256:…"] },
  "compromised": ["did:key:z6Mk...alice-op-1"],
  "seals": ["sha256:…", "sha256:…"]
}
```

A rotation is:

- **soft** if it has no `compromised` member: the op keys of earlier states
  keep counting, as superseded keys (§7.1);
- **hard** if it has a `compromised` member: statements signed by each
  listed key stop counting unless they are sealed or re-signed (§7.1,
  §9.1). A hard rotation may name the op key of any earlier state of the
  identity, including one retired long ago;
- **terminal** if it has neither `key` nor `next`: it ends rotation, not
  signing. No rotation can follow it (K9), but every op key not declared
  compromised keeps producing statements that count, as a superseded key
  (§9.6). A terminal rotation may still declare keys compromised and carry
  seals.

A rotation MAY keep its parent's op key, for example to replace only the
rotation keys.

### 5.4 Members

| Member | Inception | Rotation | Rule |
|---|---|---|---|
| `type` | required | required | exactly `"warded.key-event"` (an element whose `type` is of the reserved family `warded.key-event.*` is noted at K1, §6.1) |
| `kind` | required | required | `"inception"` or `"rotation"` |
| `identity` | forbidden | required | `did:warded` (W1): the identity the rotation belongs to |
| `sequence` | required | required | integer: exactly 0 for an inception; from 1 to 65535 for a rotation |
| `prev` | forbidden | required | `hashref`: the `event_id` of the event at sequence − 1 of the same identity (checked at K9) |
| `nonce` | required | required | `b64url` decoding to 16–64 bytes, chosen at random (≥ 128 bits of entropy) for every event. It makes identities distinct and salts the event's commitments (§5.5). |
| `key` | required | required if and only if `next` is present | `did:key`: the op key of this state |
| `next` | required | required if and only if `key` is present | object with exactly the members `threshold` and `digests`: `digests` is an array of 1–8 `hashref`, strictly ascending (hence unique); `threshold` is an integer from 1 to the length of `digests` |
| `compromised` | forbidden | optional | array of 1–16 `did:key`, strictly ascending: op keys of earlier states declared compromised (checked at K9) |
| `seals` | forbidden | optional | array of 1–256 `hashref`, strictly ascending: statement seals (§5.5) |

Key events follow the general rules of RFC-0004 §3 (closed objects, no
`null` value, patterns of RFC-0006 §4.0, "strictly ascending" in the byte
order of the UTF-8 encodings; every value so ordered here is ASCII), except
that they carry no `spec` member (§5.8). A member not listed for the
event's `kind` is `E_SCHEMA`, and so is a rotation with exactly one of `key`
and `next`.

### 5.5 Identifiers, commitments and seals

```
event_id          = hashref("warded/v1/key-event-id",   payload)
nextdigest(k, E)  = hashref("warded/v1/next-key",       {"key": k, "nonce": E.nonce})
seal(T, P)        = hashref("warded/v1/statement-seal", {"tag": T, "payload": P})
```

- `event_id` identifies a key event. It covers the payload, not the
  signatures. The identifier of an identity is derived from its
  inception's `event_id` (§2.2).
- `nextdigest(k, E)` is the commitment, in the key event `E`, to the
  rotation key `k` (a `did:key` string). It is salted with `E.nonce`: one
  rotation key gives unrelated digests in different events and different
  identities (AN-008), and a digest reveals nothing about its key until
  that key signs. A rotation key is **revealed** when it signs a rotation.
- `seal(T, P)` is the seal of a statement whose payload is `P` and whose
  signature tag (RFC-0006 §6.2) is `T`: `"warded/v1/consent"`,
  `"warded/v1/delegation"`, `"warded/v1/revocation-status"` or
  `"warded/v1/negotiation-event"`. It covers the payload and not the
  signature, so a statement re-signed with another key keeps its seal, as
  it keeps its identifier.

The objects `{"key": k, "nonce": E.nonce}` and `{"tag": T, "payload": P}`
are hashed as written, canonicalized with `warded-jcs-v1` (RFC-0006 §3);
`P` is the parsed payload object. The three hash tags are registered in
RFC-0006 §5.

### 5.6 Envelope and signatures

```json
{
  "payload": { …key event payload… },
  "signatures": [
    { "alg": "Ed25519", "key": "did:key:z6Mk…", "value": "<86 b64url characters>" },
    { "alg": "Ed25519", "key": "did:key:z6Mk…", "value": "<86 b64url characters>" }
  ]
}
```

The envelope has exactly the members `payload` and `signatures`.
`signatures` is an array of 1–9 signature objects, **strictly ascending by
`key`**, so no key signs an event twice. Each signature object has exactly
`alg`, `key` and `value`, with the syntax of RFC-0004 §6.2: `alg` matches
`^[A-Za-z0-9-]{1,32}$` (only `"Ed25519"` is supported), `key` is a
`did:key`, and `value` matches `^[A-Za-z0-9_-]{1,128}$`. Every signature is
computed over `M("warded/v1/key-event", payload)` (RFC-0006 §6.2). The
envelope itself is never hashed.

`sigkeys(E)` is the set of the `key` values of the signatures of `E`.

### 5.7 Signer rules

- **Inception** `I`: `sigkeys(I) = {I.key}`. Exactly one signature, by the
  op key, which proves possession of it. Rotation keys do not sign an
  inception.
- **Rotation** `R` with parent `P` (the event whose `event_id` is
  `R.prev`): let `C = { k ∈ sigkeys(R) | nextdigest(k, P) ∈ P.next.digests }`,
  the rotation keys of `P` that `R` reveals. Then:
  1. `|C| ≥ P.next.threshold`;
  2. if `R` has a `key`: `R.key ∈ sigkeys(R)` (proof of possession of the
     new op key) and `R.key ∉ C`;
  3. `sigkeys(R) ⊆ C ∪ {R.key}`: no other key signs (for a terminal
     rotation, `sigkeys(R) ⊆ C`);
  4. no key of `C` is the `key` of `P` or of an event reachable from `P`
     through `prev` (`Anc(R)`, §6.3): a key that was an op key of the
     chain never signs a later rotation as a rotation key.
- **No self-commitment**: an event never commits to its own op key:
  `nextdigest(E.key, E) ∉ E.next.digests` for every event `E` that has a
  `key`.
- **No promotion**: a rotation never names as its op key a rotation key
  that an earlier state of its chain committed, revealed or not:
  `nextdigest(R.key, A) ∉ A.next.digests` for every rotation `R` that has
  a `key` and every event `A` of `Anc(R)` (§6.3) that has a `next`, the
  inception included.
  For `A = P`, rule 2 already excludes it, since `R.key` signs `R`.

These rules **separate the roles**. A rotation key never becomes an op
key of its chain, whether the parent or an earlier state committed it and
whether or not a rotation revealed it; an op key is never a rotation key
of its own state; and a key that was an op key of a state never signs a
later rotation of that chain as a rotation key. Holders of rotation keys
(for example guardians) therefore never become signers of the identity's
statements through a rotation they sign, and a thief of an op key, current
or former, signs no rotation from any state of the chain that introduced
that key, so it can neither rotate, declare a compromise, seal, terminate
nor fork the identity from that chain: no state up to that key committed
it as a rotation key, and no later rotation of that chain accepts it as
one, even if the holder committed it again. Verifiers check these rules
at K7 and K9 (§6).

Without the no-promotion rule, rule 2 would look only at the parent's
commitments and rule 4 only at the op keys of `Anc(R)`, so a rotation
could name as its op key a rotation key that an ancestor of its parent
committed. That key would stay a rotation key of the earlier state: with
the rest of that state's threshold (none if the threshold is 1), a thief
of the op key could sign a rotation from that state, forking the
identity (§6.4), declaring compromised any op key up to the fork, or
ending it with a terminal rotation (ADR-0009, confirmation 11). The rule
covers the commitments of `Anc(R)` only; a commitment made on another
branch of a fork is outside it (§10, Op key theft).

### 5.8 Versioning: no `spec` member

Key events, and the key event log of §8, carry **no `spec` member**. Their
format is fixed by their `type` together with the tags
`warded/v1/key-event-id`, `warded/v1/next-key`, `warded/v1/statement-seal`
and `warded/v1/key-event`, whose `v1` names the construction, not the
protocol version (RFC-0006 §5). Consequently:

- a `did:warded` identifier and every `event_id` stay the same across
  protocol versions: a bundle `spec` change never requires an identity to
  be re-incepted (ADR-0009, decision D5);
- every verifier of `warded/0.6` or of a later protocol version MUST
  accept key events in this format and apply §5 and §6 to them unchanged.
  A later version MUST NOT change the schema, the constructions, the
  signer rules or the steps K1–K9 of the type `"warded.key-event"`. A
  version that needs another key event format (for example witness
  configuration for M2b.1, or a new key type) defines a new `type` value
  in the reserved family `warded.key-event.*` (K1), and new tags. A
  `warded/0.6`, `warded/0.7` or `warded/0.8` verifier notes an element of
  a reserved type `E_UNSUPPORTED_KEY_EVENT` and never uses it, so key
  events that mix formats are INDETERMINATE for it, never INVALID;
- how the signature of a statement is judged against valid key events
  (§7) is a rule of the protocol version of the bundle that carries the
  statement, like every other verification rule;
- a seal (§5.5) covers the payload of a statement, its `spec` member
  included. A statement issued again under another protocol version is a
  new statement with another seal: a seal of the old one does not cover
  it, and it needs its own seal or a key that counts. Statements are
  re-issued under each protocol version, never re-minted, so no seal is
  ever expected to carry over (ADR-0011).

This is a first instalment, for identities only, of the cross-spec
continuity debt recorded in ADR-0008 (decision D4). RFC-0004 §4.1
(`warded/0.8`) discharges the rest of the debt for agreements;
statements are re-issued, never re-minted (ADR-0011).

### 5.9 Transport and assembly

Key events travel in the optional `key_events` member of an RFC-0004
bundle (RFC-0004 §7), of an RFC-0005 negotiation bundle (RFC-0005 §7.1)
and of an RFC-0007 request bundle (RFC-0007 §5.1): an array of 0–256
envelopes, absent being equivalent to `[]`. They also travel in a key
event log (§8).

- The list is flat: the events of any number of identities, in any order.
  The order affects only which error is reported first (§6).
- Each embedded RFC-0004 bundle carries its own `key_events`. The key
  events of a negotiation bundle, or of a request bundle (RFC-0007 §5.1),
  are never used for its embedded bundles,
  so an embedded result always equals the standalone result (RFC-0005
  §9.8). A compromise declaration present only in the outer `key_events`
  therefore affects no candidate: to apply it to a candidate, add it, with
  the events it needs under `prev`, to that candidate's embedded bundle
  and to every other embedded bundle that judges the identity. A consumer
  that holds key events of an identity judged by a candidate's embedded
  result, newer than that result's `identities` report, MUST add them to
  the embedded bundle and verify again before relying on the candidate's
  `ACCEPTED` status (RFC-0005 §10.2).
- Assemblers SHOULD include, for every `did:warded` actor whose signature
  is in the bundle, that identity's key events from its inception to the
  latest event they know, closed under `prev`, and SHOULD include only
  key events they have verified. They MUST NOT include two key events with
  the same `event_id` (K3). Two copies of one key event share their
  payload but may differ in their signatures: when deduplicating, they
  MUST keep a copy that passes K1–K7 and, for a rotation whose parent they
  include, the signer rules of K9 clause 2, if they hold one.
- A relying party MAY add key events to a bundle it received, as it may
  add revocation statuses (RFC-0003 §5.3): the bundle is not signed.
  Adding an actor's latest key events is how a relying party applies a
  compromise declaration that the assembler left out (§9.3). Whoever adds
  key events MUST merge them by `event_id`, keeping one copy of each event
  as above: a second copy of an event the bundle already holds makes the
  bundle INVALID (K3). Whoever adds key events SHOULD keep the list within
  256 elements by dropping the key events of identities that the bundle
  does not judge.

## 6. Validation of key events (K1–K9)

The steps below run once on the presented key events: in RFC-0004 after
step A8 and before D1, in RFC-0005 after N5 and before V1, in RFC-0007
after Q5 and before D1, and in VerifyKeyEvents (§8) after the container
check. "**Fail X**" and "**Note
X**" have the meaning of RFC-0004 §8.1. No step reads `at`: the outcome
depends only on the bytes.

### 6.1 Each element (K1–K7)

For each element `e` of the presented key events, in array order:

- **K1. Schema.** If `e` is an object with a member `payload` that is an
  object whose member `type` is a string matching
  `^warded\.key-event\.[a-z0-9][a-z0-9-]{0,31}$` (a **reserved key event
  type**, kept for the formats of later versions, §5.8), mark `e`
  unusable with the pending note `E_UNSUPPORTED_KEY_EVENT` and continue
  with the next element (K2–K7 are skipped). Otherwise `e` satisfies §5.6
  (envelope and signature syntax, signatures strictly ascending by `key`,
  rules 1–4 for every signature `key`) and its `payload` satisfies §5.4
  for its `kind`: exactly the members allowed, the terminal form, value
  ranges, `threshold` at most the length of `digests`, strict ascending
  order of `digests`, `compromised` and `seals`, rules 1–4 for `key` and
  for each `compromised` entry, W1 for `identity`. Otherwise fail
  `E_SCHEMA`.
- **K2. Keys.** `payload.key` if present, then each entry of
  `payload.compromised` in array order, then each signature `key` in array
  order, satisfies rules 5–6 (§3.1); otherwise fail `E_KEY`.
- **K3. Duplicates.** Compute `event_id` (§5.5). If an earlier element has
  the same `event_id`, fail `E_DUPLICATE_KEY_EVENT`.
- **K4. Algorithm.** If the `alg` of any signature is not `"Ed25519"`,
  mark `e` unusable with the pending note `E_UNSUPPORTED_ALG`, and
  continue with the next element (K5–K7 are skipped).
- **K5. Encoding.** The `value` of each signature, in array order, passes
  RFC-0006 §6.4 steps 1–4; otherwise fail `E_SIGNATURE_ENCODING`. K5
  checks every signature of `e` before K6 verifies any: an element whose
  first signature does not verify and whose second is badly encoded fails
  `E_SIGNATURE_ENCODING`.
- **K6. Signatures.** Each signature, in array order, verifies (RFC-0006
  §6.4 step 5) under its `key` over `M("warded/v1/key-event", payload)`;
  otherwise fail `E_SIGNATURE`.
- **K7. Inception.** If `e` is an inception: `sigkeys(e) =
  {payload.key}`, otherwise fail `E_KEL_AUTHORITY`; then
  `nextdigest(payload.key, e) ∉ payload.next.digests`, otherwise fail
  `E_KEL`.

**Pending notes.** K1 and K4 do not note at once. After K1–K7 have run
for every element, the run notes `E_UNSUPPORTED_KEY_EVENT` once for each
element marked at K1, then `E_UNSUPPORTED_ALG` once for each element marked
at K4, each in array order. The first note of the run therefore does not
depend on the order of the key events (RFC-0005 §13). K8 and K9 start only
after K1–K7 have run for every element.

An element that passes K1–K7 is **usable**. An element marked at K1 or K4
is **unusable**: it takes no part in resolution or in any judgement. Every
other outcome is INVALID, so no other kind of unusable key event exists.

### 6.2 Resolution (K8)

- **K8.** The **resolved** key events are the smallest set that contains
  every usable inception, and every usable rotation whose `prev` is the
  `event_id` of a resolved event. The set does not depend on the order of
  the elements. `Id(e)` is `identity(e.payload)` (§2.2) for an inception
  and `e.payload.identity` for a rotation.

A usable rotation that is not resolved is **dangling**: its parent is
absent or unusable, or is itself dangling. Dangling rotations are never
checked further and never cause a failure; they matter only through
`Gap` (§6.4).

### 6.3 Chain checks (K9)

- **K9.** For each resolved rotation `R`, in array order (the order of
  the presented key events, not the order of `prev` links or of
  `sequence`), with `P` its parent (the resolved event whose `event_id` is
  `R.prev`, unique by K3) and `Anc(R)` the set made of `P` and every event
  reachable from `P` through `prev`:
  1. `R.identity = Id(P)`, `R.sequence = P.sequence + 1`, and `P` is not
     terminal; otherwise fail `E_KEL`;
  2. `R` satisfies the rotation signer rules 1–4 of §5.7 with respect to
     `P` (rule 4: no revealed rotation key is the `key` of an event in
     `Anc(R)`); otherwise fail `E_KEL_AUTHORITY`;
  3. every entry of `R.compromised` is the `key` of an event in `Anc(R)`;
     if `R` has a `key`, that key is in no `compromised` list of `R` or of
     an event in `Anc(R)`; if `R` has a `next`, `nextdigest(R.key, R) ∉
     R.next.digests` (no self-commitment); and if `R` has a `key`,
     `nextdigest(R.key, A) ∉ A.next.digests` for every event `A` of
     `Anc(R)` that has a `next` (no promotion, §5.7: no earlier state of
     the chain committed the new op key as a rotation key, revealed or
     not). Otherwise fail `E_KEL`.

The three clauses are checked for one rotation before the next rotation
is examined, so the first failing rotation in array order decides the
code.

After K9, the resolved events of each identity form a tree rooted at its
inception, and every edge of the tree was authorized by the rotation keys
of the parent state.

Apart from the role rules of §5.7 within one chain (K7, K9 clauses 2 and
3), there is no rule against reusing a key across events or identities:
authentic, well-formed key events of other identities never make a bundle
INVALID, and an op key may persist across rotations. The use of a
participant's op key as a delegation audience is noted by RFC-0003 step
C14a (`E_PARTY_KEY`), not here.

### 6.4 Derived state

For an actor identifier `X`, let `E(X)` be the set of resolved events `e`
with `Id(e) = X`. It is empty if `X` has no resolved inception, and always
empty for a `did:key`. Then:

| Term | Definition |
|---|---|
| `Fork(X)` | the smallest `sequence` at which two distinct events of `E(X)` have the same `prev` (**duplicity**), or none |
| `Prefix(X)` | the events of `E(X)` whose `sequence` is less than `Fork(X)`, or all of `E(X)` if there is no fork. It is a single chain from the inception. |
| `Tip(X)` | the event of `Prefix(X)` with the highest `sequence` |
| `Current(X)` | `Tip(X).key` if there is no fork and `Tip(X)` is not terminal; otherwise none |
| `OpKeys(X)` | the `key` values of all the events of `E(X)`, on every branch |
| `Compromised(X)` | the union of the `compromised` lists of all the rotations of `E(X)`, on every branch |
| `Seals(X)` | the union of the `seals` lists of the rotations of `Prefix(X)` only; seals after a fork are ignored |
| `Gap(X)` | true if and only if some dangling rotation has `identity` equal to `X` |

Bounds: within the 1 MiB input limit, at most 256 key events of at most 9
signatures each per run, hence at most 2304 Ed25519 verifications and at
most 35 191 `nextdigest` computations: one per inception at K7, and for
each rotation `R` at most one per signature at K9 clause 2 and, at K9
clause 3, one for self-commitment and one per event of `Anc(R)` for no
promotion. A single chain of 256 events reaches the bound (1 + 255 × 10 +
(1 + 2 + … + 255) = 1 + 2550 + 32 640): the cost is quadratic in the
length of a chain, and each computation hashes a few hundred bytes.

## 7. Judging signatures

### 7.1 KeyState

`KeyState(X, k, s)` judges a signature made for the `did:warded` actor `X`
by the key `k` (a `did:key` that satisfies rules 1–6, and whose signature
over the statement has verified), on a statement whose seal is `s` (§5.5).
It returns **ok(basis)**, where basis is `current`, `superseded` or
`sealed`, or **note** with an INDETERMINATE code. The first matching rule
wins:

- **KS1.** `E(X)` is empty (no resolved inception): note `E_KEL_MISSING`.
- **KS2.** `Gap(X)`: note `E_KEL_MISSING`. A missing event may hold a
  rotation or a compromise declaration, so a gap fails safe, as a missing
  parent does in a negotiation (RFC-0005 G1).
- **KS3.** `k ∉ OpKeys(X)`: note `E_KEY_UNKNOWN`. This holds even after a
  terminal tip: a withheld branch or state may introduce `k`.
- **KS4.** `Fork(X)` is `f` and every event of `E(X)` whose `key` is `k`
  has a `sequence` of at least `f`: note `E_KEL_DUPLICITY`.
- **KS5.** `k ∈ Compromised(X)`: if `s ∈ Seals(X)`, ok(sealed); otherwise
  note `E_KEY_COMPROMISED`.
- **KS6.** If `k = Current(X)`, ok(current); otherwise ok(superseded).

The seal `s` is needed only at KS5; an implementation MAY compute it only
there.

Where conditions overlap, the first matching rule decides (informative):

| Situation | Rule | Result |
|---|---|---|
| a gap, and `k` unknown | KS2 | note `E_KEL_MISSING` |
| a gap, and `k` declared compromised | KS2 | note `E_KEL_MISSING` |
| a fork, and `k` unknown | KS3 | note `E_KEY_UNKNOWN` |
| `k` introduced after the fork, and declared compromised on its branch | KS4 | note `E_KEL_DUPLICITY` |
| `k` introduced after the fork, statement sealed in the prefix | KS4 | note `E_KEL_DUPLICITY` |
| `k` introduced before the fork, declared compromised on any branch, statement not sealed in the prefix | KS5 | note `E_KEY_COMPROMISED` |
| `k` introduced before the fork, declared compromised, statement sealed in the prefix | KS5 | ok(sealed) |
| a fork, and `k` introduced before it and never declared | KS6 | ok(superseded) |

K9 clause 3 lets a rotation declare only keys of its ancestors, so a key
introduced after a fork can be declared only on its own branch, and is
then reported as duplicity, not as a compromise.

The callers are RFC-0004 steps D9 (delegations), S8 (revocation statuses)
and C9a (self-signed consents), RFC-0005 step V9 (negotiation events), and
RFC-0007 steps D9 and S8, which are those of RFC-0004 run on a request
bundle.
Before calling KeyState, each caller checks that `signature.key`
satisfies rules 5–6 (`E_KEY` otherwise) and that the signature verifies
under it (`E_SIGNATURE` otherwise). D9 and S8 do not note every result:
D9 keeps the code with the delegation, and step C10 notes it only if a
chain reaches that delegation (RFC-0004 §8.5); S8 notes only when
`InChain` fails (RFC-0004 §8.6, and §7.4 below).

### 7.2 `did:key` actors

For a `did:key` actor `X`, the rule of `warded/0.5` is unchanged: the
signature counts if `k = X` (basis non-transferable), and the caller fails
`E_SIGNER_MISMATCH` otherwise. A `did:key` has no key state: KeyState is
never called for it, and no key event changes how its signatures are
judged.

### 7.3 InChain

`InChain(X, k)` holds if and only if `E(X)` is not empty and `k ∈
OpKeys(X)`: authorized key events prove that `k` was an op key of `X` at
some point, on some branch.

### 7.4 Polarity

- A **positive statement** counts for a `did:warded` actor only if
  KeyState returns ok. Positive statements are consents, delegations, the
  `active` list of a revocation status (freshness), and negotiation events.
- A **restriction** counts in full if KeyState returns ok. If KeyState
  returned a note and `InChain(issuer, k)` holds, it still counts, but
  only for the statements that `k` itself signed: a key can always
  withdraw what it granted, never what other keys granted. If
  `InChain(issuer, k)` fails, it counts for nothing. The only restriction
  is the `revoked` list of a revocation status (RFC-0003 §8): the
  `revoked` list of a status that is not judged ok, signed by a key in the
  issuer's presented chain, revokes only the delegations whose
  `signature.key` is `k`. Consequently:
  - a delegation signed by a key that the issuer's rotation authority
    later declared compromised can always be revoked, by that key or by a
    key that counts;
  - a key that the issuer's presented chain does not contain (a
    stranger's key) never revokes anything;
  - a thief of an op key, or anyone holding an op key that survives, can
    revoke after the declaration only the delegations that key signed;
  - a genuine revocation that a declared key made of a delegation signed
    by another key stops counting, unless the status is sealed or
    re-signed with a key that counts (§9.1). After a hard rotation the
    owner seals or re-signs those statuses (§10, Op key theft; §11;
    ADR-0009, confirmation 10).

### 7.5 Reporting

The callers report two lists (RFC-0004 §9.3, RFC-0005 §11.3, RFC-0007
§9.2).

`identities`: one **identity report** per `did:warded` actor on which
KeyState was called during the run, sorted by identifier:

```json
{ "identity": "did:warded:…", "tip": "sha256:…", "sequence": 2,
  "terminal": false, "fork": null, "compromised": ["did:key:z6Mk…"] }
```

`tip` is the `event_id` of `Tip(X)`, `sequence` its `sequence`, `terminal`
is `true` if `Tip(X)` is a terminal rotation and `false` otherwise, `fork`
is `Fork(X)` or `null`, and `compromised` is `Compromised(X)`, sorted. If
`E(X)` is empty, `tip`, `sequence`, `terminal` and `fork` are `null` and
`compromised` is `[]`. A report has exactly these six keys. Holders of newer
key events compare `tip` and `sequence` with what they hold, as holders of
a negotiation compare `heads` (RFC-0005 §13).

`key_basis`: one entry `{"actor": X, "key": k, "basis": b}` for each
distinct triple for which KeyState returned ok(superseded) or ok(sealed)
during the run, with `b` the string `"superseded"` or `"sealed"`, sorted by
`actor`, then `key`, then `basis` (byte order). It shows which statements
count by a key that is no longer current, or that was declared compromised
and sealed. ok(current) judgements and `did:key` signatures are not listed.
An entry has exactly these three keys.

## 8. VerifyKeyEvents

`VerifyKeyEvents(bytes)` verifies a list of key events on its own: for
example a key event log obtained out of band, to compare its tips with the
`identities` of a result.

Input: the raw bytes of a **key event log**:

```json
{ "type": "warded.key-event-log", "key_events": [ …key event envelopes… ] }
```

The object has exactly the members `type` (exactly
`"warded.key-event-log"`) and `key_events` (an array of 0–256 elements).
It has no `spec` member (§5.8), and the entry point takes no `at`.

Steps:

- **P1.** The `warded-json-v1` checks (RFC-0006 §2.1, as RFC-0004 step
  P1); on failure, fail with the reported code.
- **L1.** The value is a key event log as above; otherwise fail
  `E_SCHEMA`.
- **K1–K9** (§6) on `key_events`.

Result:

```json
{ "verdict": "VALID | INVALID | INDETERMINATE", "error": "E_… or null",
  "identities": [ …identity reports (§7.5)… ] }
```

- **INVALID** if a step failed. `error` is the failing code and
  `identities` is `null`.
- **INDETERMINATE** if nothing failed but the run noted an element (K1
  or K4), or a dangling rotation exists (a gap, whether or not its
  `identity` has a resolved inception), or an identity has a fork. `error`
  is the first note of the run (`E_UNSUPPORTED_KEY_EVENT` before
  `E_UNSUPPORTED_ALG`, §6.1) if there is one, otherwise `E_KEL_MISSING` if
  a dangling rotation exists, otherwise `E_KEL_DUPLICITY`.
- **VALID** otherwise, with `error` `null`.

| Code | Verdict | Step |
|---|---|---|
| `E_SIZE`, `E_UTF8`, `E_JSON`, `E_STRING`, `E_NUMBER`, `E_DUPLICATE_KEY`, `E_DEPTH` | INVALID | P1 |
| `E_SCHEMA` | INVALID | L1, K1 |
| `E_KEY` | INVALID | K2 |
| `E_DUPLICATE_KEY_EVENT` | INVALID | K3 |
| `E_SIGNATURE_ENCODING` | INVALID | K5 |
| `E_SIGNATURE` | INVALID | K6 |
| `E_KEL_AUTHORITY` | INVALID | K7, K9 clause 2 |
| `E_KEL` | INVALID | K7, K9 clauses 1 and 3 |
| `E_UNSUPPORTED_KEY_EVENT` | INDETERMINATE | K1 (pending note) |
| `E_UNSUPPORTED_ALG` | INDETERMINATE | K4 (pending note) |
| `E_KEL_MISSING` | INDETERMINATE | a dangling rotation (gap) |
| `E_KEL_DUPLICITY` | INDETERMINATE | a fork |

Unless the verdict is INVALID, `identities` holds one identity report per
resolved inception, sorted by identifier. The result has exactly the keys
above; an implementation MAY add a non-normative `detail` string, which
conformance ignores.

VALID means that, for each identity, the log holds a single chain from its
inception, every event authorized by its parent's rotation keys, and that
nothing in it was unsupported. It does not mean the log is complete: an
event may exist that the log does not hold (§9.3). An element of a
reserved key event type (K1) is noted `E_UNSUPPORTED_KEY_EVENT`; an
element whose `type` is neither `"warded.key-event"` nor reserved is
`E_SCHEMA`.

## 9. Meaning and limits

### 9.1 What a judgement establishes

An ok judgement establishes, relative to the presented key events only,
that `k` was an op key of `X` in a chain authorized, from the inception
that `X` names, by the rotation keys each state committed to, and that `k`
was introduced before any fork. In addition:

- **current**: `k` is the op key of the tip, which is not terminal;
- **superseded**: `k` is not the op key of a non-terminal tip without a
  fork: it was replaced, the identity was terminated, or the identity
  forked after `k` was introduced. The statement counts nevertheless: a
  routine rotation does not retire what the replaced key signed (ADR-0009,
  decision D2);
- **sealed**: `k` was declared compromised, but the identity's rotation
  authority sealed this exact statement.

A statement signed with a key declared compromised counts again in two
ways, which need no new object: its seal is listed in a rotation of the
prefix (it may be added by any later rotation), or the same payload is
**re-signed** with a key that counts. A re-signed statement keeps its
identifier (`delegation_id`, `status_id`, `event_id`) and its payload, so
chains and graphs that reference it are unchanged. The re-signed envelope
replaces the old one: RFC-0004 steps C5, D4 and S3 and RFC-0005 step V4
forbid both copies in one bundle, and assemblers keep the copy whose key
counts.

### 9.2 What a judgement does not establish

- **Not that the presented key events are the latest.** A later rotation,
  compromise declaration or fork branch may exist that the bundle does not
  hold (§9.3).
- **Not that a key never declared compromised was not stolen.** A thief of
  an op key can sign statements that count until a declaration is
  presented. Statements signed with a superseded key keep counting unless
  that key is declared compromised: whoever holds a retired key that was
  never declared can still produce statements that count. A hard rotation
  closes this for the keys it names (§10).
- **Not when anything was signed.** Statements and key events carry no
  verified time; a superseded key may have signed after its replacement.
- **Not that a compromise declaration is true.** The rotation authority
  can declare a genuine key compromised in order to disown statements it
  signed (repudiation). The declaration is visible in
  `identities[].compromised`, but it cannot be prevented until third-party
  time evidence exists (ADR-0009, deferred).
- **Nothing about the compromise of a `did:key`.** A `did:key` can neither
  rotate nor declare a compromise; `key_revocation: "unsupported"` says so
  (§9.4).
- **Not that the identity is controlled by anyone today.**

### 9.3 Withholding

Withholding key events is a completeness limit: the absence of a key
event never makes a key event defective, and KeyState only notes. The
result still follows the key events presented, and not only towards
INDETERMINATE:

- a withheld later rotation or declaration: statements by a stolen key
  count;
- a withheld event in the middle of a chain: `E_KEL_MISSING` (KS2);
- a withheld state that introduces `k`: `E_KEY_UNKNOWN` (KS3);
- a withheld fork branch: the duplicity is not seen;
- withholding or adding authentic key events can flip a result between
  VALID (or INDETERMINATE) and INVALID `E_REVOKED`, in both directions,
  because they change which delegations a revocation status revokes
  (§7.4). A status whose key is in the issuer's presented chain but not
  judged ok, because of a presented declaration, fork branch or dangling
  rotation, revokes only the delegations its key signed, and every
  delegation of its issuer once that event is withheld; adding a rotation
  that seals the status, or that introduces its key, widens it in the
  same way, and withholding that rotation narrows it again (a status
  whose key the presented chain does not contain revokes nothing). This
  follows from ADR-0009, confirmation 10, and is accepted by design
  (confirmation 12): no rule that lets a `did:warded` status revoke
  anything can judge its key without the key events presented.

Mitigations in `warded/0.8`: results report, in `identities`, the tip,
fork and compromised keys of each judged identity; VerifyKeyEvents (§8)
verifies a key event log obtained elsewhere; and `key_revocation` says
`"unchecked"` (§9.4). A relying party making a current decision SHOULD
obtain the actor's latest key events by its own means (from the actor,
from a counterparty, or from a file the actor publishes), add them to the
bundle (merged by `event_id`, and for a negotiation bundle also to each
embedded bundle that judges the identity, §5.9), and verify again.
Publication and discovery are transport: no
verification step depends on them. Witness checkpoints that bound
withholding, as `max_age` bounds withheld delegation revocations
(RFC-0003 §9), are planned as M2b.1 (ADR-0009, decision D4).

### 9.4 `key_revocation`

The `key_revocation` value of a result (RFC-0004 §9.3, RFC-0005 §11.3,
RFC-0007 §9.2) is:

- `"unsupported"` if at least one actor whose signature the result relies
  on is a `did:key`, whose compromise cannot be expressed, or if the run
  relied on no signature, or if it is INVALID or halted. It was the only
  value from `warded/0.2` to `warded/0.5`, and stays the value of every
  result whose relied-on actors include a `did:key`;
- `"unchecked"` if the result relies on the signature of at least one
  actor and every such actor is a `did:warded`: the compromise declarations
  among the presented key events were applied, and declarations withheld
  from the bundle are unbounded. It is the identity-key counterpart of a
  `check=none` delegation link (RFC-0003 §4.1);
- `"fresh"`: reserved for witness checkpoints with a maximum age (M2b.1,
  ADR-0009). A `warded/0.6`, `warded/0.7` or `warded/0.8` verifier never
  produces it.

The **actors a result relies on** are:

- for an RFC-0004 result (VerifyBundle, and the `result` of each
  candidate of RFC-0005), the participants whose consent was counted
  (`valid_consents`), whether the consent was signed with the
  participant's own key or through a delegation chain rooted in the
  participant;
- for the outer result of RFC-0005 (VerifyNegotiation), the actors of the
  established events (RFC-0005 §8): the usable events that V9 did not
  note;
- for an RFC-0007 result (VerifyRequest), the owner, the issuer of the
  root of the request's chain, if the chain was counted (RFC-0007 step
  QT); otherwise none. The agent that signed the request is a delegate.
  The bound agreement, if any, is verified by its own RFC-0004 run, whose
  `key_revocation` is not merged into the request's result.

Delegates are not relied-on actors: the audiences of delegation links,
hence the issuers of non-root links and the signers of delegated
consents, are `did:key` keys whose compromise is handled by delegation
revocation, reported by `delegation_revocation` (RFC-0003 §11.4). A
consent of a `did:warded` participant signed by its delegate therefore
leaves `key_revocation` at `"unchecked"` if every other counted
participant is a `did:warded`. RFC-0004 §9.3, RFC-0005 §11.3 and RFC-0007
§9.2 apply this definition.

### 9.5 Forged signatures are INDETERMINATE for `did:warded`

For a `did:key` actor, a signature by another key fails
`E_SIGNER_MISMATCH` (INVALID). For a `did:warded` actor, a signature by a
key that the presented key events do not contain is INDETERMINATE
(`E_KEY_UNKNOWN`), because a withheld rotation could introduce that key and
INVALID must depend only on the bytes presented. Consumers MUST treat
INDETERMINATE as "not established" (RFC-0004 §9.1). Defective key events
remain INVALID.

### 9.6 Termination

A terminal rotation ends rotation, not signing and not history: every op
key of the identity keeps its judgement, and the last op key counts as
superseded, so whoever holds it, or holds an earlier op key never declared
compromised, can still produce statements that count. A terminal rotation
SHOULD therefore declare compromised every op key of the identity that may
survive anywhere, and the statements those keys genuinely signed that must
keep counting SHOULD be sealed in it or before it. A terminal rotation
does not implicitly declare its op keys compromised: that would
un-establish every genuine statement of a key retired in good order, or
force its holder to seal all of them (ADR-0009, clarification 12).

To **decommission** an identity, its holder stops signing with every op
key, seals what must keep counting (in earlier hard rotations if more than
256 seals are needed), publishes a terminal rotation that declares every
op key that may survive, sends it to its counterparties, and destroys the
rotation keys of every state that it still holds (§10, Retired rotation
keys; §11).

## 10. Security and privacy considerations

- **Self-certification.** A `did:key` is its public key, and a
  `did:warded` is the hash of its inception. No resolver can lie about
  either; attributing another inception to a `did:warded` needs a SHA-256
  second preimage.
- **No race on pre-rotation.** The commitments that authorize the first
  rotation are part of the hashed inception, and those of each later
  rotation part of its hashed parent. A thief who obtains an op key cannot
  add, change or outrun a commitment, unlike successor keys committed after
  the fact (ADR-0009, prior art).
- **Op key theft.** The thief can sign statements that count until a
  compromise declaration is presented. Until then, the revocation
  statuses it signs can revoke every delegation of the identity whose
  `delegation_id` it learns. After the declaration, their `revoked` lists
  count only for the delegations that the stolen key itself signed
  (§7.4): a thief, or anyone holding an op key that survives, can still
  revoke those, for good, but no delegation signed by another key. This
  only denies service and never makes a forged statement count. A
  delegation of the stolen key that the owner re-signs with a key that
  counts, instead of sealing it, is out of the thief's reach: its old
  copy no longer counts (RFC-0004 D9), and its new copy was not signed by
  the stolen key. The thief cannot rotate, declare a compromise, seal,
  terminate or fork the identity: K9 rejects a chain in which the stolen
  key is also a rotation key of an earlier state (no promotion) or signs
  a later rotation as one (rule 4), so the stolen key never signs a
  rotation of the chain that introduced it (§5.7; ADR-0009, confirmation
  11). The only exception needs a fork that the rotation keys made
  themselves: a key named as op key on one branch and committed as a
  rotation key on another can, with the rest of that commitment's
  threshold, sign a rotation of the other branch, which may declare
  compromised the op keys up to the fork; every key introduced after the
  fork is already `E_KEL_DUPLICITY` (KS4), and holders SHOULD generate
  every op key fresh (Choosing m and n, below). The owner recovers with a
  hard rotation declaring the key compromised, plus seals of the genuine
  statements or re-signing (§9.1; Signing log, below). The genuine
  statuses of the
  declared key that revoke delegations signed by other keys stop counting
  for those delegations unless they are sealed or re-signed with a key
  that counts: the owner seals or re-signs them in the same recovery
  (ADR-0009, confirmation 10).
- **Rotation key theft.** With n rotation keys committed and a threshold
  m, a thief holding fewer than m of them cannot rotate. The owner, holding
  at least m others, rotates to a fresh set and destroys every remaining
  key of the old one, so that the stolen keys can never reach the
  threshold (Retired rotation keys). Whoever holds at least m of them
  controls the identity: the identity is lost, and the thief can also
  declare compromised any op key of the chain up to that state,
  un-establishing every unsealed statement of the identity (Repudiation).
  If the owner rotates too, the two rotations sharing a parent are a
  portable proof of duplicity (`E_KEL_DUPLICITY` for the keys introduced
  after the fork). No rule picks a winner: the owner must start a new
  identity.
- **Retired rotation keys.** The rotation keys committed by a state can
  sign a rotation from that state for ever, even after another rotation
  from it was published: the second rotation is a fork. A fork makes every
  key introduced after it `E_KEL_DUPLICITY` (KS4), voids every seal at or
  after it (`Seals` covers the prefix only), and its branch can declare
  compromised any op key up to the fork, since declarations count on every
  branch. Whoever gathers m rotation keys of any past state can therefore
  freeze the identity's later keys and repudiate its unsealed statements,
  at any time. Holders SHOULD commit fresh rotation keys in every rotation,
  and SHOULD destroy every rotation key that a state committed, revealed or
  not, as soon as a rotation from that state is published.
- **Loss.** Losing the op key: if it is known to be destroyed, a soft
  rotation by the rotation keys suffices, and nothing is lost; if it was
  lost with a device, a backup or a synchronized keychain that someone
  else may hold, it may survive, and SHOULD be retired by a hard rotation
  (below). Losing rotation keys: while at least m of them remain, rotate at
  once to a fresh set that excludes the lost ones, then destroy the rest of
  the old set (Retired rotation keys). If fewer than m remain (more than
  n − m lost), the identity is **frozen**: its op key still signs, but it
  can never rotate, so the compromise of that op key can never be
  declared, its delegations stay live until they expire or are revoked,
  results that rely on it still say `"unchecked"`, and agreements that name
  it can never be moved to another identity (RFC-0004 A7.4 forbids
  replacing a participant). Its holder SHOULD create a new identity while
  the op key still works, move to it, and then revoke the frozen
  identity's delegations. Losing everything: the identity is dead, and
  every past signature keeps its judgement. Splitting a rotation key with a
  secret-sharing scheme needs nothing from the protocol.
- **Choosing m and n.** Holders SHOULD use a threshold below the number of
  rotation keys (for example 2 of 3: a cold device, a paper key, a guardian
  or an organisation officer), so that one lost rotation key does not
  freeze the identity. A threshold of 1 of 1 is allowed but leaves no
  recovery if that key is lost. Rotation keys SHOULD be generated fresh for
  each identity and each state, kept offline, and never used as op keys or
  for anything else. A rotation signed by a rotation key that was an op key
  of an earlier state of its chain is rejected (K9 clause 2,
  `E_KEL_AUTHORITY`), so committing a former op key only wastes a
  commitment. Conversely, a rotation that names as its op key a rotation
  key that an earlier state of its chain committed, revealed or not, is
  rejected (K9 clause 3, `E_KEL`; K9 clause 2, `E_KEL_AUTHORITY`, for a
  key of the parent state): a rotation key never becomes an op key.
  Holders SHOULD generate every new op key fresh, and never take it from
  a set of rotation keys, whichever state or branch committed it (§5.7).
- **Hard rotation for keys that may survive.** A soft rotation leaves the
  replaced key able to produce statements that count (§9.2). A holder that
  retires a key that may survive anywhere (a device backup, a synchronized
  keychain, a sold device) SHOULD retire it with a hard rotation that
  declares it compromised, together with seals of the statements it
  genuinely signed that must keep counting, in the same rotation or an
  earlier one (§11).
- **Signing log.** Sealing needs a durable record of what each key signed.
  Implementations that sign for a `did:warded` SHOULD keep a **signing
  log**: for each statement, written at signing time, its signature tag,
  its seal (§5.5) and the key that signed it, in append-only storage
  mirrored off the signing host. A seal cannot be withdrawn: once a
  rotation of the prefix carries it, the statement counts for good. After
  a theft, the holder SHOULD seal only statements that a copy of the log
  kept outside the compromised host confirms (a thief with access to the
  host can add its own statements to the log there), and re-sign the
  others on request, after checking each one.
- **Seal capacity.** A rotation carries at most 256 seals (about 19 KB),
  and the 1 MiB input limit leaves room for about 13 000 seals in a whole
  bundle, shared by every identity it judges. Holders SHOULD seal only
  statements that must keep counting, re-sign the others on request, and
  retire keys by hard rotations early and often rather than all at once.
  Gateways SHOULD sign consents through short-lived delegations
  (RFC-0003), so that a declaration needs few seals. Compaction of key
  event logs, required before 1.0, is recorded as debt (ADR-0009).
- **Repudiation.** Declaring a key compromised un-establishes every
  unsealed statement it signed, including genuine ones, whoever declares
  it: the owner, or a thief holding m rotation keys of any state (Rotation
  key theft, Retired rotation keys). Counterparties that need durable
  commitments SHOULD obtain a seal of the statement in a rotation they
  hold, keep the latest key events of the actors they rely on, and watch
  `identities[].compromised`. A seal holds unless m rotation keys of a
  state before it survive: they can fork the identity before the seal and
  void it. Third-party time evidence that would separate "signed before
  the declaration" from "signed after" is deferred (ADR-0009).
- **Same key, two actors.** The same Ed25519 key may be a `did:key` actor
  and an op key of a `did:warded` identity. They remain different actors
  (§4): a compromise declared in the identity's key events never affects
  the `did:key` actor. A holder MAY use its existing `did:key` as the first
  op key of a new `did:warded`; nothing interprets this, and agreements
  that name the `did:key` keep naming it (RFC-0004 A7.4 forbids replacing
  a participant in an amendment).
- **Several devices.** A state has one op key (§5.4), and until delegated
  negotiation events (milestone M3.1) every negotiation event of a
  `did:warded` actor is signed by it. An actor that negotiates from
  several devices therefore copies one op key to each; that key may survive
  on any of them, and SHOULD be retired only by a hard rotation with seals.
  Consents can instead be signed on each device by its own `did:key`,
  through RFC-0003 delegations.
- **Poisoning.** Anyone can add key events to a bundle. An element with an
  unsupported `alg` or of a reserved type makes the result INDETERMINATE
  (K4, K1). A dangling rotation naming an identity makes INDETERMINATE
  only the results that judge that identity (KS2). An authentic but
  unauthorized rotation chained to a real event makes the bundle INVALID
  (K9), as a junk consent does (RFC-0004 §13), and so does a second copy
  of an event the bundle already holds (K3). None of these ever yields a
  false VALID. Assemblers drop such events, and whoever adds key events
  merges them by `event_id` (§5.9).
- **Withholding and adding authentic key events.** Whoever assembles a
  bundle chooses which authentic key events it holds. Besides hiding a
  declaration or a fork (§9.3), that choice can flip a result between
  VALID (or INDETERMINATE) and INVALID `E_REVOKED`: withholding the
  declaration, fork branch or dangling rotation that keeps a revocation
  status's key from being judged ok, or adding a rotation that seals that
  status or introduces its key, makes the status revoke every delegation
  of its issuer instead of only those its key signed, or instead of none;
  the reverse makes it revoke less. A presenter can therefore obtain
  VALID for a delegation that the complete key events revoke, or
  `E_REVOKED` for one they do not. This is accepted (ADR-0009,
  confirmation 12): a relying party making a current decision obtains the
  issuer's latest key events itself and verifies again (§9.3), and
  `identities` reports the tip that each judgement used.
- **Denial of service.** At most 256 key events per bundle or log, 9
  signatures per event, 8 commitments, 16 declarations and 256 seals per
  event: at most 2304 signature verifications and 35 191 `nextdigest`
  computations (§6.4, quadratic in the length of a chain), and resolution
  is linear in the number of events. A key event envelope of type
  `"warded.key-event"` has depth at most 4 (envelope → `payload` → `next`
  → `digests`), so a bundle or a key event log reaches depth 6 through
  such events; an element of a reserved type (K1) is bounded only by the
  depth limit of P1 (RFC-0006 §2.1).
- **Lifetime.** The limit of 256 key events per bundle is shared by every
  identity the bundle judges. An identity with a long history can only be
  judged in a bundle holding its whole chain from the inception;
  compaction or checkpoints of key event logs are required before 1.0
  (ADR-0009).
- **Correlation (AN-008).** Commitments are salted per event, so the same
  rotation key (for example one guardian helping several people) gives
  unrelated digests until it signs. Once it signs a rotation, its
  `did:key` is public and links the identities it served.
- **Visibility of key events (AN-008).** Every holder of a bundle sees the
  key events it carries: the op key history, the number of rotations, the
  keys declared compromised, and the seals. A seal reveals nothing about a
  statement without the statement, but confirms a guess, and a list of
  seals reveals how many statements were ratified. Selective disclosure is
  deferred.
- **Nonce quality.** Verifiers cannot check that a nonce was random. A
  predictable nonce lets others precompute an identity or test a guessed
  rotation key against a digest; generators MUST draw nonces from a
  cryptographically secure random source.
- **Small-order and non-canonical keys** are rejected so that no
  identifier can "verify" signatures it did not make, and so that all
  verifiers agree (rules 5–6, RFC-0006 §6.5).
- **Key types.** Only Ed25519 is defined. A new key type, including a
  post-quantum one, needs a new key event `type`, of the reserved family
  `warded.key-event.*`, and new tags (§5.8).

## 11. Operations (informative)

This section gathers, as checklists, what §5 to §10 imply for the holder
of a `did:warded` identity. It adds no rule.

**Incept.**

1. Generate the op key on the device that will sign statements, and n
   rotation keys, each kept offline or by its own holder and used for
   nothing else (§10, Choosing m and n).
2. Draw a random nonce, compute the commitments `nextdigest(k, I)` with
   it, sort them, and choose a threshold m below n.
3. Sign the inception with the op key alone (K7), derive the identifier
   (§2.2), and publish the inception where counterparties can fetch it.
4. Start the signing log (§10).

**Soft rotation** (a routine change of op key or of rotation keys, when
every key it retires is known to be destroyed):

1. Generate the new op key, or keep the current one (§5.3), and fresh
   rotation keys for the new state; commit them with the new event's own
   nonce.
2. Sign with m rotation keys committed by the tip and with the new op key
   (proof of possession, K9 clause 2), and with no other key.
3. Publish the rotation and send it to counterparties (§9.3), then destroy
   every rotation key of the parent state (§10, Retired rotation keys).

**Hard rotation** (an op key may survive in someone else's hands):

1. From a copy of the signing log kept off the signing host, list the
   statements of each key to declare that must keep counting (§10, Signing
   log, Seal capacity), including every genuine revocation status of that
   key that revokes a delegation signed by another key (§7.4).
2. Declare the keys compromised and seal those statements in the same
   rotation, or seal them in earlier rotations; otherwise proceed as for a
   soft rotation.
3. Re-sign on request the genuine statements left unsealed.

**Recovery from loss** (§10, Loss). An op key known to be destroyed needs
a soft rotation, and one that may survive a hard rotation. If rotation
keys are lost and at least m remain, rotate at once to a fresh set. If
fewer than m remain, the identity is frozen: create a new identity, move
to it, then revoke the frozen identity's delegations.

**Decommission** (§9.6). Stop signing; seal what must keep counting;
publish a terminal rotation that declares every op key that may survive;
send it to counterparties; destroy the remaining rotation keys.

**Pitfalls.**

- A declaration published before the seals of the genuine statements of
  the declared key un-establishes them until the seals follow: declare and
  seal in the same rotation.
- A rotation that names a new op key without its signature fails
  `E_KEL_AUTHORITY`: the device that will hold the new op key takes part
  in the ceremony.
- A rotation that names as its op key a rotation key that the parent
  committed fails `E_KEL_AUTHORITY`, and one that an earlier state
  committed, revealed or not, fails `E_KEL` (no promotion, §5.7): every
  new op key is generated fresh, never taken from a set of rotation keys,
  whichever branch committed it.
- A negotiation `join` signed by a key later declared compromised is no
  longer established: unless it is sealed or re-signed, its actor is no
  longer a member, and the actor's later events are inert `E_NOT_MEMBER`,
  even when the new op key signs them (RFC-0005 §8).
- Two rotations from one parent are a fork: never sign a second rotation
  from a state once a first one is signed, even if the first was never
  published.

## 12. Version history

- `warded/0.8` (milestone M6, ADR-0011): no change to identifiers, key
  events, steps K1–K9, KeyState or InChain. §5.8 records that RFC-0004
  §4.1 discharges the rest of the ADR-0008 D4 debt for agreements, and
  that statements are re-issued under each protocol version, never
  re-minted, which closes the seal part of the ADR-0009 debt by
  construction. A rotation that seals a statement re-issued under
  `warded/0.8` lists the new seal, so it is a new key event; inceptions,
  hence `did:warded` identifiers, do not change.
- `warded/0.7` (milestone M5, ADR-0010): no change to identifiers, key
  events, steps K1–K9, KeyState or InChain. New positions in §3.3: the
  `servers` entries of a resource delegation (either form, syntax only),
  and the `issuer` (`did:key` only) and `server` (either form, syntax
  only) of a request (RFC-0007). RFC-0007 runs K1–K9 on the key events of
  a request bundle and calls KeyState at its steps D9 and S8; its result
  reports `key_revocation`, `identities` and `key_basis` (§7.5, §9.4).
- `warded/0.6` (milestone M2b, ADR-0009, maintainer decisions D1–D6 of
  2026-12-09): new identifier form `did:warded` (§2.2, rule W1 in §3.2);
  the positions that accept it (§3.3); key events, commitments, seals and
  their envelope (§5); steps K1–K9, with the no-promotion check of K9
  clause 3 (ADR-0009, confirmation 11), the reserved key event types and
  the derived state (§6); KeyState, InChain, polarity and the `identities` and
  `key_basis` reports (§7); VerifyKeyEvents (§8); meaning and limits (§9);
  operations (§11, informative). Key events carry no `spec` member (§5.8).
  Maintainer confirmations 1–12 of 2026-12-09 refine these decisions
  (ADR-0009); confirmation 12 records that withholding or adding key
  events can flip a result to or from `E_REVOKED` (§9.3).
  The `did:key` rules are unchanged, and the promise of `warded/0.1` is
  kept: every `did:key` remains valid as a single-key, non-transferable
  identity. The former §5 (security considerations) is now §10.
- `warded/0.1` to `warded/0.5`: `did:key` was the only identifier form;
  rules 1–6 unchanged throughout. Under `warded/0.1` a valid identifier
  was called a "valid M1 actor identifier".
