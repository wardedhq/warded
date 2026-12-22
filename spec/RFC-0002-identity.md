# RFC-0002 — Identity: `did:key` keys and rotatable `did:warded` identities

| | |
|---|---|
| Status | Draft (normative for milestones M1 to M6, M2b and M2b.1) |
| Protocol version | `warded/0.8` (pre-release). The `did:key` rules (§2.1, §3.1) are unchanged since `warded/0.1`; `did:warded` and key events of type `"warded.key-event"` are new in `warded/0.6` and unchanged in `warded/0.7` and `warded/0.8`; witnessed key events (§5.10), witness checkpoints (§5.11) and key-state freshness (§7.6) are new in `warded/0.8`. Key events and witness checkpoints carry no `spec` member (§5.8). See §12. |
| License | CC-BY-4.0 (see `spec/LICENSE`) |
| Related | RFC-0006 (encodings, hashing, signatures, domain tags), RFC-0004 (agreements, validation algorithm), RFC-0003 (delegation, revocation), RFC-0005 (negotiation), RFC-0007 (resource requests), ADR-0004 (signature profile), ADR-0009 (identity rotation and recovery, decisions D1–D6), ADR-0010 (resource requests), ADR-0011 (agreement continuity), ADR-0012 (witness checkpoints) |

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

Since `warded/0.8` (milestone M2b.1, ADR-0012), an identity may also
designate **witnesses** in its key events (§5.10): `did:key` holders that
sign dated **witness checkpoints** of the latest key event of the identity
they accepted (§5.11). A grant of a witnessed identity counts only while a
threshold of its witnesses vouch, within a maximum age of the verification
time, for key events that the bundle holds (§7.6). Withholding a later
rotation or compromise declaration from a bundle then stops helping after
that age, as withholding a delegation revocation does (RFC-0003 §9).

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

**Key-state freshness** (§7.6) is a separate judgement, and the only one
that reads the witness checkpoints presented and the verification time. It
never changes what KeyState returns, it gates only grants (a self-signed
consent, a delegation chain), never a revocation, and it only notes
(INDETERMINATE), never fails.

Out of scope (ADR-0009 and ADR-0012 list each deferred item and its
milestone): third-party time evidence, a
`did:warded` delegation audience or delegated signer, more than one op key
per state and statements signed by a threshold of keys, identities
delegated by an organisation, compaction of key event logs (required
before 1.0), a link from a `did:key` to a `did:warded`, key types other
than Ed25519, selective disclosure of key events, publication and
discovery of key events and of witness checkpoints (transport), gossip
between witnesses, `did:warded` witnesses, a verifier input that requires
an identity to be witnessed, human-readable names, and network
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
- **Witnessed key event**: a key event of type
  `"warded.key-event.witnessed"` (§5.10). Its `witnesses` member
  designates the identity's **witnesses**, a threshold and a maximum
  age.
- **Witness checkpoint**: a witness's signed statement that, as of the
  time it declares, the latest key event of an identity that it had
  accepted is a given event (§5.11). The **presented checkpoints** are the
  `witness_checkpoints` of the RFC-0004 bundle or RFC-0007 request bundle
  being verified (§5.9).
- **Key-state freshness**: whether, at the verification time, enough
  designated witnesses vouch recently enough for key events the bundle
  holds (KeyFresh, §7.6).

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
| `witnesses.keys` entries of a witnessed key event | `did:key` only | §5.10 |
| witness checkpoint `identity` | `did:warded` only | §5.11 |
| witness checkpoint `witness` and `signature.key` | `did:key` only | §5.11 |

A `did:warded` value in a position that accepts only `did:key`, and a
`did:key` value in the `identity` member of a key event or of a witness
checkpoint, are `E_SCHEMA`.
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
| `type` | required | required | exactly `"warded.key-event"`. A witnessed key event, of type `"warded.key-event.witnessed"`, follows these rules and §5.10; an element of any other type of the reserved family `warded.key-event.*` is noted at K1 (§6.1) |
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

Key events of type `"warded.key-event"` and of every type
`"warded.key-event.*"`, witness checkpoints (§5.11), and the key event log
of §8 carry **no `spec` member**. Their format and meaning are fixed by
their `type` together with their tags: `warded/v1/key-event-id`,
`warded/v1/next-key`, `warded/v1/statement-seal` and `warded/v1/key-event`
for key events of both defined types (§5.10), and
`warded/v1/witness-checkpoint-id` and `warded/v1/witness-checkpoint` for
witness checkpoints. The `v1` of a tag names the construction, not the
protocol version (RFC-0006 §5). Consequently:

- a `did:warded` identifier, every `event_id` and every `checkpoint_id`
  stay the same across protocol versions: a bundle `spec` change never
  requires an identity to be re-incepted (ADR-0009, decision D5), nor a
  witness to sign its checkpoints again (ADR-0012);
- every verifier of `warded/0.6` or of a later protocol version MUST
  accept key events of type `"warded.key-event"` and apply §5 and §6 to
  them, and every verifier of `warded/0.8` or of a later version MUST also
  accept witnessed key events (§5.10) and witness checkpoints (§5.11). A
  verifier notes an element of a reserved key event type that its version
  does not define `E_UNSUPPORTED_KEY_EVENT` and never uses it, so key
  events that mix formats are INDETERMINATE for it, never INVALID: a
  `warded/0.6` or `warded/0.7` verifier notes every witnessed key event,
  and a `warded/0.8` verifier every other reserved type;
- how the signature of a statement is judged against valid key events
  (§7), and whether a witnessed identity is fresh (§7.6), are rules of the
  protocol version of the bundle that carries the statement, like every
  other verification rule;
- a seal (§5.5) covers the payload of a statement, its `spec` member
  included. A statement issued again under another protocol version is a
  new statement with another seal: a seal of the old one does not cover
  it, and it needs its own seal or a key that counts. Statements are
  re-issued under each protocol version, never re-minted, so no seal is
  ever expected to carry over (ADR-0011).

**Rule for later versions** (ADR-0012, maintainer decision M6-2: outcomes
are frozen, not text). A later version MUST NOT change the outcome of
steps K1–K9 for any list of elements of type `"warded.key-event"`; it may
change their text only to add inputs or steps whose absence changes no
outcome. A version that needs another key event format defines a new `type`
in the reserved family (K1): verifiers that do not support it note it
(`E_UNSUPPORTED_KEY_EVENT`), and a later version may decide it. A new
format reuses an existing tag where it uses the same construction, because
`type` is inside every hashed and signed payload, and defines a new tag
only where a construction changes. RFC-0004 §4.1.1 (S4) applies the same
rule to agreement objects; statements are re-issued at every version,
never re-minted (ADR-0011).

`warded/0.8` is the first version to apply this rule. It decides the
reserved type `"warded.key-event.witnessed"` (§5.10), which reuses the
four key event tags because its constructions are those of the type
`"warded.key-event"`, and defines new tags only for witness checkpoints, a
new construction. The outcome of K1–K9 for a list of elements of type
`"warded.key-event"` is that of `warded/0.6` and `warded/0.7`. From
`warded/0.8` on, the rule binds the witnessed type and witness checkpoints
as it binds the type `"warded.key-event"`: a later version MUST NOT change
the outcome of K1–K9 for a list of key events of the two defined types,
nor that of CP1–CP7 (§6.5) for a list of witness checkpoints.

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

Witness checkpoints (§5.11) travel in the optional `witness_checkpoints`
member of an RFC-0004 bundle (RFC-0004 §7) and of an RFC-0007 request
bundle (RFC-0007 §5.1): an array of 0–256 envelopes, in any order, absent
being equivalent to `[]`. An RFC-0005 negotiation bundle has no such
member, since its outer record reads no verification time (RFC-0005
§7.1), and neither has a key event log (§8).

- The checkpoints of a bundle serve its own run only, as its key events
  do: those of a request bundle never apply to its embedded agreement
  bundle, and each embedded bundle of a negotiation bundle carries its
  own. To apply a checkpoint to an embedded bundle, add it there, to
  every embedded bundle that judges its identity.
- For each witnessed `did:warded` actor whose statements a bundle relies
  on, assemblers SHOULD include the newest checkpoint they hold from each
  witness that the identity's latest key event designates. An assembler
  that holds a checkpoint whose `head` it lacks SHOULD obtain and include
  the missing key events rather than drop the checkpoint: dropping it
  hides from the assembler itself the evidence that a key event is
  withheld.
- Assemblers MUST NOT include two checkpoints with the same
  `checkpoint_id` (CP3). A relying party MAY add checkpoints to a bundle
  it received, as it may add key events; whoever adds them MUST merge them
  by `checkpoint_id`, and SHOULD keep the list within 256 elements by
  dropping the checkpoints of identities that the bundle does not judge,
  then the older checkpoints of each witness.
- A relying party making a current decision SHOULD obtain the latest
  checkpoints itself, from the designated witnesses or from the identity's
  holder, as it obtains key events (§9.3). How they are obtained is
  transport: no verification step depends on it.

### 5.10 Witnessed key events

A **witnessed key event** is a key event of type
`"warded.key-event.witnessed"`. Its envelope (§5.6), its signer rules
(§5.7), its constructions (§5.5) and every member of §5.4 follow the
rules of the type `"warded.key-event"`, for the same `kind` (inception,
rotation or terminal rotation), with `type` read as this value. Its
payload has one more member, **required**, `witnesses`, which designates
the identity's witnesses:

```json
{
  "payload": {
    "type": "warded.key-event.witnessed",
    "kind": "rotation",
    "identity": "did:warded:…",
    "sequence": 3,
    "prev": "sha256:…",
    "nonce": "kq83vEjRWeJCrze8SNFZ4A",
    "key": "did:key:z6Mk…",
    "next": { "threshold": 2, "digests": ["sha256:…", "sha256:…", "sha256:…"] },
    "witnesses": {
      "threshold": 2,
      "keys": ["did:key:z6Mk…", "did:key:z6Mk…", "did:key:z6Mk…"],
      "max_age": 86400
    }
  },
  "signatures": [ … §5.6 … ]
}
```

| Member | Rule |
|---|---|
| `witnesses` | required in every event of this type: an object with exactly the members `threshold`, `keys` and `max_age`. A key event of type `"warded.key-event"` has no such member (its schema is closed: `E_SCHEMA`) |
| `witnesses.keys` | array of 1–8 `did:key`, strictly ascending (hence unique): the witnesses. Rules 1–4 are checked at K1, rules 5–6 at K2 |
| `witnesses.threshold` | integer from 1 to the length of `keys`: how many distinct witnesses must vouch (§7.6) |
| `witnesses.max_age` | integer from 60 to 31536000: the maximum age, in seconds, of a checkpoint that counts (§7.6); the range of RFC-0003 §4.1 |

- **Constructions.** `event_id`, `nextdigest`, seals and the signing input
  are those of §5.5 and §5.6, with the same tags, and the `did:warded` of
  a witnessed inception is derived by §2.2. `type` is inside every hashed
  and signed payload, so a witnessed key event and a key event of type
  `"warded.key-event"` never share an identifier or a signing input
  (§5.8).
- **Mixed chains.** A rotation of either type may have a parent of either
  type: K8 and K9 compare identifiers, identities, sequences, keys and
  commitments, never `type`.
- **No inheritance.** Each witnessed key event states its configuration in
  full. An identity **adopts** witnessing by a witnessed inception or a
  witnessed rotation, **changes** it by a witnessed rotation with other
  `witnesses`, and **drops** it by a rotation of type `"warded.key-event"`,
  terminal or not. Only rotation keys sign rotations (§5.7), so only the
  identity's rotation authority can adopt, change or drop witnessing;
  whoever holds only an op key never can.
- **Configuration in effect.** The configuration that governs freshness is
  that of the presented tip, `Witnesses(X)` (§6.4).
- **Role separation.** A witness key is never the op key of the event
  that designates it or of one of that event's ancestors, nor a rotation
  key that the event commits to (K7, K9 clause 4), so that one stolen hot
  key never both signs statements and vouches for the key state that
  makes them count. Verifiers compare a witness key with nothing else: a
  rotation key that the event reveals, or that an ancestor committed to,
  passes K7 and K9 unless the event commits to it again, although WO-8
  (§5.11) forbids a witness to use such a key.
- **Other types.** Every other value of the reserved family
  `warded.key-event.*` stays reserved and noted (K1), including
  `"warded.key-event.witness"`.

A key event envelope of this type has depth at most 4 (envelope →
`payload` → `witnesses` → `keys`), as one of type `"warded.key-event"`
(§10, Denial of service).

### 5.11 Witness checkpoints

A **witness checkpoint** is an envelope with exactly the members `payload`
and `signature`:

```json
{
  "payload": {
    "type": "warded.witness-checkpoint",
    "identity": "did:warded:…",
    "sequence": 3,
    "head": "sha256:…",
    "witness": "did:key:z6Mk…",
    "issued_at": "2026-12-10T09:00:00Z"
  },
  "signature": { "alg": "Ed25519", "key": "did:key:z6Mk…", "value": "…" }
}
```

| Member | Rule |
|---|---|
| `type` | exactly `"warded.witness-checkpoint"` |
| `identity` | `did:warded` (W1): the identity whose key events the witness follows |
| `sequence` | integer from 0 to 65535: the `sequence` of `head` |
| `head` | `hashref`: the `event_id` of the latest key event of `identity` that the witness had accepted at `issued_at` |
| `witness` | `did:key` (rules 1–4 at CP1, rules 5–6 at CP2): the witness that signs |
| `issued_at` | `timestamp` (RFC-0006 §4.1): the witness's time when it signed. It is a declaration, trusted only because the identity designated the witness, as the `issued_at` of a revocation status is trusted because of its issuer (RFC-0003 §5) |

The payload has exactly these six members and **no `spec` member**
(§5.8). `signature` has exactly the members `alg`, `key` and `value`, with
the syntax of RFC-0004 §6.2 (`key` a `did:key` that satisfies rules 1–4),
and `signature.key` equals `payload.witness` (CP4). Checkpoints follow the
general rules of RFC-0004 §3: closed objects, no `null` value, the
patterns of RFC-0006 §4.0.

Constructions, with tags registered in RFC-0006 §5 and §6.2:

```
checkpoint_id = hashref("warded/v1/witness-checkpoint-id", payload)
signature     = Ed25519 over M("warded/v1/witness-checkpoint", payload)
```

`checkpoint_id` covers the payload, not the signature.

**Meaning.** A witness that signs a checkpoint states: "As of `issued_at`,
I held a key event log in which `identity` has a single chain from its
inception, without gap or fork, accepted by §6, whose latest event is
`head`, at `sequence`, and I had accepted no later key event of
`identity`." A checkpoint approves no event, says nothing about any
statement, and is not time evidence for statements. `identity` and
`sequence`, which `head` determines, are kept so that two checkpoints of
one witness are self-contained evidence of its equivocation (§10,
Witnesses); `witness`, which the signature names, is kept so that the
payload describes itself, and so that two witnesses that attest one head
in the same second sign distinct payloads (CP3).

**Witness rules.** WO-1 to WO-9 are normative for witnesses, as the issuer
rules of RFC-0003 §5.3 are for status issuers. Verifiers cannot check
them; the bound of §9.3 holds for witnesses that follow them.

- **WO-1. Verify before accepting.** A witness accepts an event of `X`
  only if its key event log of `X`, from the inception through that event,
  passes VerifyKeyEvents (§8) with the verdict VALID: a single chain, no
  gap, no fork and nothing unsupported. A key event log holds at most 256
  events, so a witness can follow an identity only while its whole history
  fits in one log, until compaction of key event logs (ADR-0009, debt)
  extends this rule.
- **WO-2. Designation.** A witness signs a checkpoint whose `head` is an
  event `h` only if `h`, or the parent of `h`, designates it. A witness
  that `h` removes therefore attests `h` once, which is the evidence
  against a presenter who stops at the parent of `h`, and then stops.
- **WO-3. Monotonic.** The head of `X` only advances along `prev`: a
  witness never signs a head older than one it already signed for `X`, nor
  a different head at a sequence it already signed.
- **WO-4. Fork.** Once a witness holds two authentic events of `X` with
  the same `prev`, it never signs for `X` again. It keeps both events and
  sends them to the holder as evidence of duplicity, so a forked identity
  goes stale within `max_age`. Attesting the first branch seen would let a
  presenter withhold the other.
- **WO-5. Persist before signing.** A witness durably stores `head`,
  `sequence` and `issued_at` for `X` before it releases a checkpoint.
  After a restore that may have lost state, it signs nothing for `X` until
  it has merged the holder's full log of `X` again.
- **WO-6. Honest time.** `issued_at` is the witness's clock when it signs:
  never later than that, and never earlier than its last `issued_at` for
  `X`.
- **WO-7. Cadence.** While it is designated, a witness signs its current
  head of `X` again at least every `max_age / 2`, so that holders always
  have a checkpoint within the maximum age.
- **WO-8. Key hygiene.** A witness key signs only checkpoints. It is never
  an op key, a rotation key, a delegation audience or a gateway key. A
  retired witness SHOULD destroy its key.
- **WO-9. Merge.** A witness accepts authentic key events of `X` from
  anyone, merges them by `event_id` (§5.9), and signs a checkpoint of a new
  head promptly.

## 6. Validation of key events (K1–K9) and of witness checkpoints (CP1–CP7)

Steps K1–K9 below run once on the presented key events: in RFC-0004 after
step A8, in RFC-0005 after N5 and before V1, in RFC-0007 after Q5, and in
VerifyKeyEvents (§8) after the container check. In RFC-0004 and RFC-0007,
steps CP1–CP7 (§6.5) then run once on the presented checkpoints, before
step D1. "**Fail X**" and "**Note X**" have the meaning of RFC-0004 §8.1.
No step of this section reads `at`: the outcome depends only on the bytes.

### 6.1 Each element (K1–K7)

For each element `e` of the presented key events, in array order:

- **K1. Schema.** Let `t` be `payload.type` when `e` is an object with a
  member `payload` that is an object whose member `type` is a string.
  1. If `t` is `"warded.key-event.witnessed"`, `e` satisfies §5.6 and its
     `payload` satisfies §5.4 for its `kind`, with `type` read as this
     value, and §5.10: the `witnesses` object with exactly its three
     members, 1–8 `keys`, strictly ascending, each satisfying rules 1–4,
     `threshold` at most their number, `max_age` in range. Otherwise fail
     `E_SCHEMA`.
  2. Otherwise, if `t` matches
     `^warded\.key-event\.[a-z0-9][a-z0-9-]{0,31}$` (a **reserved key
     event type**, kept for the formats of later versions, §5.8), mark
     `e` unusable with the pending note `E_UNSUPPORTED_KEY_EVENT` and
     continue with the next element (K2–K7 are skipped).
  3. Otherwise `e` satisfies §5.6 (envelope and signature syntax,
     signatures strictly ascending by `key`, rules 1–4 for every signature
     `key`) and its `payload` satisfies §5.4 for its `kind`: exactly the
     members allowed (`witnesses` is not one of them), the terminal form,
     value ranges, `threshold` at most the length of `digests`, strict
     ascending order of `digests`, `compromised` and `seals`, rules 1–4
     for `key` and for each `compromised` entry, W1 for `identity`.
     Otherwise fail `E_SCHEMA`.
- **K2. Keys.** `payload.key` if present, then each entry of
  `payload.compromised` in array order, then each entry of
  `payload.witnesses.keys` in array order (witnessed type), then each
  signature `key` in array order, satisfies rules 5–6 (§3.1); otherwise
  fail `E_KEY`.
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
  `E_KEL`; then, if `e` is a witnessed key event, for each entry `w` of
  `payload.witnesses.keys`, `w ≠ payload.key` and `nextdigest(w, e) ∉
  payload.next.digests`, otherwise fail `E_KEL` (role separation, §5.10).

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
     not). Otherwise fail `E_KEL`;
  4. if `R` is a witnessed key event, for each entry `w` of
     `R.witnesses.keys`: `w` is not `R.key`, if `R` has a `key`; `w` is
     not the `key` of an event of `Anc(R)`; and, if `R` has a `next`,
     `nextdigest(w, R) ∉ R.next.digests` (role separation, §5.10).
     Otherwise fail `E_KEL`.

The four clauses are checked for one rotation before the next rotation
is examined, so the first failing rotation in array order decides the
code. Clause 4 applies to witnessed rotations only: a rotation of type
`"warded.key-event"` may name as its op key a key that an earlier event
designated as a witness. As the tip, it designates no witness at all, and
a later witnessed rotation of the chain cannot designate that key again.
The second condition of clause 4 is membership in the set of the op keys
of `Anc(R)`.

After K9, the resolved events of each identity form a tree rooted at its
inception, and every edge of the tree was authorized by the rotation keys
of the parent state.

Apart from the role rules of §5.7 and §5.10 within one chain (K7, K9
clauses 2 to 4), there is no rule against reusing a key across events or
identities:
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
| `Witnesses(X)` | the `witnesses` object of `Tip(X)`, if `E(X)` is not empty and `Tip(X)` is a witnessed key event (§5.10); otherwise none. `X` is **witnessed** if and only if `Witnesses(X)` is not none. Under a fork, `Tip(X)` is the last event of `Prefix(X)`, so the configuration is the one in effect before the fork |

Bounds: within the 1 MiB input limit, at most 256 key events of at most 9
signatures each per run, hence at most 2304 Ed25519 verifications and at
most 37 239 `nextdigest` computations: one per inception at K7; for each
rotation `R`, at most one per signature at K9 clause 2 and, at K9 clause
3, one for self-commitment and one per event of `Anc(R)` for no promotion;
and for each witnessed key event, one per witness key, at most 8, at K7
or K9 clause 4. A single chain of 256 witnessed events reaches the bound
(1 + 255 × 10 + (1 + 2 + … + 255) + 256 × 8 = 1 + 2550 + 32 640 + 2048;
35 191 without witnessed events): the cost is quadratic in the length of a
chain, and each computation hashes a few hundred bytes.

### 6.5 Witness checkpoints (CP1–CP7)

In RFC-0004 and RFC-0007, these steps run once, after K9 and before D1, on
the presented checkpoints: the elements of the bundle's
`witness_checkpoints` member (`[]` if absent). As with revocation statuses
(RFC-0004 §8.6), every element is fully validated, whether or not an
identity judged by the run needs it. CP1–CP7 run for one element before
the next element is examined, so the first failing element in array order
decides the code. For each element `c`, in array order:

- **CP1. Schema.** `c` satisfies §5.11: the envelope with exactly
  `payload` and `signature`; `signature` with exactly `alg`, `key` and
  `value`, the syntax of RFC-0004 §6.2, and rules 1–4 for `key`; and a
  payload with exactly the six members and their rules (W1 for
  `identity`, rules 1–4 for `witness`). Otherwise fail `E_SCHEMA`.
- **CP2. Key.** `payload.witness` satisfies rules 5–6 (§3.1); otherwise
  fail `E_KEY`.
- **CP3. Duplicate.** Compute `checkpoint_id` (§5.11). If an earlier
  element has the same `checkpoint_id`, fail `E_DUPLICATE_CHECKPOINT`.
- **CP4. Signer.** `signature.key` equals `payload.witness`; otherwise
  fail `E_SIGNER_MISMATCH`.
- **CP5. Algorithm.** If `signature.alg` is not `"Ed25519"`, note
  `E_UNSUPPORTED_ALG`, mark `c` unusable, and continue with the next
  element (CP6 and CP7 are skipped).
- **CP6. Encoding.** `signature.value` passes RFC-0006 §6.4 steps 1–4;
  otherwise fail `E_SIGNATURE_ENCODING`.
- **CP7. Signature.** The signature verifies (RFC-0006 §6.4 step 5) under
  `payload.witness` over `M("warded/v1/witness-checkpoint", payload)`;
  otherwise fail `E_SIGNATURE`. On success, `c` is **usable**.

CP5 notes at once, as RFC-0004 steps D6 and S5 do; CP3 compares `c` with
every earlier element, including those that CP5 marked unusable, since
`checkpoint_id` does not cover the signature.

No CP step reads `at` or the key state. None of the following is an error
here: a checkpoint for an identity that the bundle does not judge or whose
key events it does not hold, by a key that no presented key event
designates, for a `head` that no presented key event has, or dated after
`at`. What such a checkpoint means is decided by KeyFresh (§7.6). A
checkpoint with an unsupported `alg` is noted, not ignored: it may be the
evidence that a key event is withheld.

At most 256 checkpoints, of one signature each, add at most 256 Ed25519
verifications per run, and no `nextdigest` computation.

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

Key-state freshness (§7.6) changes none of this: the `revoked` list of a
status counts whether or not its issuer is fresh.

### 7.5 Reporting

The callers report three lists (RFC-0004 §9.3, RFC-0007 §9.2); the outer
result of RFC-0005 (§11.3) reports the first two only.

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

`key_freshness`: one entry for each element of `identities` whose
`Witnesses(X)` (§6.4) is not none, in the order of `identities`:

```json
{ "identity": "did:warded:…", "freshness": "fresh", "witnessed_at": "2026-12-09T13:00:00Z" }
```

The entry is `KeyFresh(X, at)` (§7.6): `freshness` is `"fresh"`,
`"stale"` or `"conflict"`, and `witnessed_at` is `t` for `fresh(t)` and
`null` otherwise. It is computed for every witnessed identity on which
KeyState was called, whether or not a step needed it: a witnessed identity
that only issued a revocation status has an entry too. The list is `[]` if
no identity of the report is witnessed, and `null` exactly when
`identities` is `null`. An entry has exactly these three keys. Like the
`status_times` of a chain (RFC-0003 §10.3), `witnessed_at` lets a relying
party apply a maximum age stricter than the identity's own without
verifying again.

### 7.6 KeyFresh

`KeyFresh(X, at)` tells whether, at the verification time `at`, the
designated witnesses of the `did:warded` identity `X` vouch for key events
that the bundle holds. It reads only the derived state of `X` (§6.4), the
usable checkpoints (§6.5) and `at`, and returns **unwitnessed**,
**fresh(t)** with a timestamp `t`, **stale** or **conflict**. The first
rule that returns decides:

- **KF1.** If `Witnesses(X)` is none, return unwitnessed. Otherwise let
  `W = Witnesses(X)`.
- **KF2.** A usable checkpoint `c` is **relevant** if and only if
  `c.identity` is `X`, `c.witness` is an entry of `W.keys`, and
  `c.issued_at <= at` (string comparison, RFC-0006 §4.1). A relevant
  checkpoint is **consistent** if and only if some event `e` of `E(X)` has
  `event_id(e) = c.head` and `e.sequence = c.sequence`; otherwise it is
  **conflicting**.
- **KF3.** If some relevant checkpoint is conflicting, return conflict.
- **KF4.** For each `w` of `W.keys`, let `t_w` be the greatest
  `issued_at` of the relevant checkpoints `c` of `w` for which
  `secs(at) − W.max_age <= secs(c.issued_at)` (RFC-0006 §4.2, signed
  integers), if there is any. Let `F` be the set of the `w` that have a
  `t_w`. If `|F| >= W.threshold`, return fresh(t), where `t` is the
  `W.threshold`-th greatest of the values `t_w`, one per member of `F`,
  equal values counted separately (with threshold 2 and the times 11:00,
  13:00 and 13:00, `t` is 13:00). Otherwise return stale.

(`c.x` stands for `c.payload.x`, and `e.sequence` for
`e.payload.sequence`.)

KeyFresh is called by RFC-0004 step C9b (self-signed consents) and by
RFC-0003 step C15.2 (the root issuer of a delegation chain), which RFC-0007
step QT.2 applies to a request's chain, and to compute `key_freshness`
(§7.5). At C9b and C15.2, unwitnessed and fresh(t) let the consent or the
chain count; stale is noted `E_KEY_STATE_STALE`, conflict is noted
`E_KEY_STATE_CONFLICT`, and the consent or chain is not counted. It is
never called for a `did:key`, for an RFC-0005 event (the outer record
reads no verification time), or for a revocation status.

Properties:

- **Pure.** KeyFresh is a function of the bundle bytes and `at`. It uses
  only membership, maxima and a sorted list of at most 8 timestamps, so it
  depends neither on the order of the checkpoints nor on that of the key
  events. Implementations MAY compute it once per identity and run.
- **Inclusive bounds**, as in RFC-0003 §9: a checkpoint issued exactly at
  `at`, or exactly `max_age` seconds before it, counts. `secs(at) −
  W.max_age` may be negative and is compared as a signed integer. `t` is
  the time of the oldest checkpoint of the best quorum: with the same
  checkpoints and key events, `X` stays fresh until `t` plus `max_age`.
- **Matching against `E(X)`**, not only against `Tip(X)`. A checkpoint
  says that the witness had accepted nothing beyond `head`, and the
  resolved events are closed under `prev`: a bundle that holds `head`
  holds all that the witness held at `issued_at`. Adding a newer authentic
  event that keeps the witnesses therefore never costs freshness, which
  would be a reason to withhold it. A rotation that changes the witnesses
  needs checkpoints by the new ones.
- **Conflict has no lower time bound.** A checkpoint of a designated
  witness that names an event the bundle lacks is evidence that the bundle
  is behind, however old it is. Only `issued_at <= at` is required, so a
  checkpoint dated after `at` is ignored, neither counted nor in conflict,
  and a verification repeated later at the same `at` gives the same
  result.
- **Only the witnesses of the tip count**, for freshness and for conflict.
  A checkpoint by any other key is ignored. Counting a removed witness
  would let one that no longer follows the identity keep a withheld state
  fresh for ever.
- **Forks.** A presented fork keeps the judgements of §7.1: a key
  introduced after it is `E_KEL_DUPLICITY` before freshness is examined,
  and a key introduced before it is gated by the witnesses in effect
  before the fork, whose checkpoints may name an event of any presented
  branch. Witnesses that follow WO-4 stop signing for a forked identity,
  which goes stale within `max_age`.

Worked example. `W` designates `w1`, `w2` and `w3` with threshold 2 and
`max_age` 86400; `at` is `2026-12-10T12:00:00Z`; the bundle holds
consistent checkpoints by `w1` at `2026-12-10T09:00:00Z` and at
`2026-12-10T11:00:00Z`, by `w2` at `2026-12-09T13:00:00Z` (82 800 seconds
before `at`, inside the window) and by `w3` at `2026-12-09T11:59:59Z`
(86 401 seconds, outside it). Then `t_w1 = 2026-12-10T11:00:00Z`,
`t_w2 = 2026-12-09T13:00:00Z`, `F = {w1, w2}`, and the result is
fresh(2026-12-09T13:00:00Z). If `w3` had also signed, at any time up to
`at`, a checkpoint naming an event that the bundle does not hold, the
result would be conflict.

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
It has no `spec` member (§5.8) and no `witness_checkpoints` member, and
the entry point takes no `at`: it does not judge freshness (§7.6).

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
| `E_KEL` | INVALID | K7, K9 clauses 1, 3 and 4 |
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
event may exist that the log does not hold (§9.3). Key events of both
defined types, `"warded.key-event"` and `"warded.key-event.witnessed"`,
are verified; an element of a reserved key event type (K1) is noted
`E_UNSUPPORTED_KEY_EVENT`; an element of any other `type` is `E_SCHEMA`.
The result is the same object for witnessed key events: the witnesses of
an identity are read from its tip, not from its report.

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

For a witnessed identity, **fresh(t)** (§7.6) establishes in addition,
relative to the bundle bytes and `at`, that:

- at least `threshold` distinct witnesses designated by the presented tip
  each declared, between `t` and `at`, that the latest key event of the
  identity it had accepted is one that the bundle holds, and `t` is at
  most `max_age` seconds before `at`;
- no designated witness declared, in a checkpoint of the bundle dated at or
  before `at`, a key event that the bundle lacks.

### 9.2 What a judgement does not establish

- **Not that the presented key events are the latest.** A later rotation,
  compromise declaration or fork branch may exist that the bundle does not
  hold (§9.3). For a witnessed identity found fresh, §9.3 bounds how long
  an event that enough witnesses accepted can be withheld; the bound says
  nothing about an event that they were not given.
- **Not that the witnesses are honest, or that their clocks are right.**
  `"fresh"` rests on the witnesses that the identity itself chose (§10,
  Witnesses). They bound the withholding of what they accepted: they
  detect no theft, and they date no statement.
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

**The bound for witnessed identities** (new in `warded/0.8`, ADR-0012).
Let a bundle present, for an identity `X`, a chain whose tip `P`
designates the witnesses `K` with threshold `t` and maximum age `m`, and
let it withhold an authentic key event `E*` of `X` that comes after `P`.
Let `H` be the witnesses of `K` that accepted `E*`, or a later event, at
or before a time `τ`, and `D` the witnesses of `K` that do not follow WO-1
to WO-6 (§5.11). Then:

- if `|K \ H| + |H ∩ D| < t`, KeyFresh(X, `at`) is not fresh for any `at`
  later than `τ + m`: every grant of `X` in that bundle is INDETERMINATE;
- as soon as the bundle holds one usable checkpoint, dated at or before
  `at`, by a witness of `K` that names `E*` or a later event, KeyFresh is
  conflict, whatever `at` is.

A witness of `H` that follows the rules signs, once it has accepted `E*`,
only `E*` or later events (WO-3), none of which the bundle holds; its
consistent checkpoints are therefore dated `τ` at the latest (WO-6) and
leave the window at `τ + m`. After that, only the witnesses outside `H`
and the dishonest ones can count, and they are fewer than `t`.

If all the witnesses follow the rules, it suffices that `E*` reached `n −
t + 1` of the `n` witnesses of `P`. **Withholding a key event stops
helping `max_age` seconds after it was delivered to `n − t + 1`
witnesses**, as withholding a delegation revocation stops helping
`max_age` seconds after its issuance (RFC-0003 §9). A presenter may stop
the chain at any earlier state; the bound then holds with the witnesses of
that state, which is why holders deliver an event to the witnesses of its
parent as well as to its own (§11, HO-3), and why a witness that an event
removes attests it once (WO-2).

The bound does not cover:

- an identity that is not witnessed: withholding from it is unbounded, and
  `key_revocation` says `"unchecked"` (§9.4);
- **the log before an adoption.** An identity that adopted witnesses with
  a rotation can be presented without that rotation. A key introduced at
  or after the adoption is then `E_KEY_UNKNOWN` (KS3); a key introduced
  before it is judged as a key of an unwitnessed identity, so a statement
  can be VALID with `"unchecked"`, never with `"fresh"`. A witnessed
  inception leaves no such prefix (§11, HO-1), and a relying party that
  needs the bound requires `key_revocation: "fresh"`;
- the outer record of a negotiation, which reads no verification time
  (RFC-0005 §9.1);
- the `revoked` lists of statuses, which count whether or not their issuer
  is fresh (§7.4).

Other mitigations: results report, in `identities`, the tip, fork and
compromised keys of each judged identity; VerifyKeyEvents (§8) verifies a
key event log obtained elsewhere. A relying party making a current
decision SHOULD obtain the actor's latest key events, and the latest
checkpoints of a witnessed actor, by its own means (from the actor, from a
counterparty, from a designated witness, or from a file the actor
publishes), add them to the bundle (merged by `event_id` and by
`checkpoint_id`, and for a negotiation bundle also to each embedded bundle
that judges the identity, §5.9), and verify again. Publication and
discovery are transport: no verification step depends on them.

### 9.4 `key_revocation`

The `key_revocation` value of a result (RFC-0004 §9.3, RFC-0005 §11.3,
RFC-0007 §9.2) is:

- `"unsupported"` if at least one actor whose signature the result relies
  on is a `did:key`, whose compromise cannot be expressed, or if the run
  relied on no signature, or if it is INVALID or halted. It was the only
  value from `warded/0.2` to `warded/0.5`, and stays the value of every
  result whose relied-on actors include a `did:key`;
- `"fresh"` (produced since `warded/0.8`) if the result relies on the
  signature of at least one actor and every such actor is a **witnessed**
  `did:warded` (§6.4). RFC-0004 step C9b and RFC-0003 step C15.2 count a
  witnessed actor only when KeyFresh finds it fresh, so each was fresh at
  the verification time, and a key event withheld from the bundle is
  bounded as §9.3 states. It is the identity-key counterpart of a chain
  whose links all have `check=status` (RFC-0003 §9). The outer result of
  RFC-0005 never has this value: it reads no verification time;
- `"unchecked"` otherwise: the result relies on the signature of at least
  one actor, every such actor is a `did:warded`, and at least one is not
  witnessed (in the outer result of RFC-0005, whether or not it is). The
  compromise declarations among the presented key events were applied, and
  declarations withheld from the bundle are unbounded. It is the
  identity-key counterpart of a `check=none` delegation link (RFC-0003
  §4.1).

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
counts for `key_revocation` as one that the participant signed itself.
RFC-0004 §9.3, RFC-0005 §11.3 and RFC-0007 §9.2 apply this definition.
`key_freshness` (§7.5) gives the detail for each witnessed identity.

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
  compromise declaration is presented. Until then, the revocation statuses
  it signs can revoke every delegation of the identity whose
  `delegation_id` it learns. After the declaration, their `revoked` lists
  count only for the delegations that the stolen key itself signed (§7.4):
  a thief, or anyone holding an op key that survives, can still revoke
  those, for good, but no delegation signed by another key. This only
  denies service and never makes a forged statement count. A delegation of
  the stolen key that the owner re-signs with a key that counts, instead
  of sealing it, is out of the thief's reach: its old copy no longer
  counts (RFC-0004 D9), and its new copy was not signed by the stolen key.
  The thief cannot rotate, declare a compromise, seal, terminate or fork
  the identity, nor change or drop its witnesses (§5.10): K9 rejects a
  chain in which the stolen key is also a rotation key of an earlier state
  (no promotion) or signs a later rotation as one (rule 4), so the stolen
  key never signs a rotation of the chain that introduced it (§5.7;
  ADR-0009, confirmation 11). The only exception needs a fork that the
  rotation keys made themselves: a key named as op key on one branch and
  committed as a rotation key on another can, with the rest of that
  commitment's threshold, sign a rotation of the other branch, which may
  declare compromised the op keys up to the fork; every key introduced
  after the fork is already `E_KEL_DUPLICITY` (KS4), and holders SHOULD
  generate every op key fresh (Choosing m and n, below). The owner
  recovers with a hard rotation declaring the key compromised, plus seals
  of the genuine statements or re-signing (§9.1; Signing log, below). The
  genuine statuses of the declared key that revoke delegations signed by
  other keys stop counting for those delegations unless they are sealed or
  re-signed with a key that counts: the owner seals or re-signs them in
  the same recovery (ADR-0009, confirmation 10).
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
  (below). Losing rotation keys: while at least m of them remain, rotate
  at once to a fresh set that excludes the lost ones, then destroy the
  rest of the old set (Retired rotation keys). If fewer than m remain
  (more than n − m lost), the identity is **frozen**: its op key still
  signs, but it can never rotate, so the compromise of that op key can
  never be declared, its delegations stay live until they expire or are
  revoked, results that rely on it still say `"unchecked"` (or `"fresh"`,
  if it is witnessed), and agreements that name it can never be moved to
  another identity (RFC-0004 A7.4 forbids replacing a participant). Its
  holder SHOULD create a new identity while the op key still works, move
  to it, and then revoke the frozen identity's delegations. Losing
  everything: the identity is dead, and every past signature keeps its
  judgement. Splitting a rotation key with a secret-sharing scheme needs
  nothing from the protocol.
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
- **Witnesses.** Freshness is only as strong as the honesty, and the
  clocks, of `threshold` witnesses that the identity chose, not the
  relying party. A relying party that needs more reads the `witnesses` of
  the tip and `witnessed_at` (§7.5), and decides.
  - *Dishonest witnesses.* Fewer than `threshold` of them cannot make a
    stale identity fresh. One is enough to deny freshness, with a
    checkpoint that names an event nobody holds: this only denies service,
    no more than the dangling rotation that anyone can add (Poisoning,
    below), and the holder rotates that witness out (§11, HO-6).
    `threshold` or more of the tip's witnesses acting together can keep a
    withheld state fresh; the result is then worth `"unchecked"`.
  - *Equivocation.* Two usable checkpoints by one witness for one identity
    that have the same `sequence` and different `head` values, or of which
    the later `issued_at` has the lower `sequence`, prove by themselves
    that the witness broke WO-3 or WO-6; one checkpoint whose `head` is an
    authentic event with another `sequence` proves that it signed a false
    statement. Anyone can check such evidence with CP1–CP7 and send it to
    the holder. Verification needs no rule of its own for it: a checkpoint
    that names an event the bundle lacks, or a false `sequence`, is a
    conflict (KF3), and equivocation among presented events gives a
    dishonest witness nothing more than its own vouching. It is never
    INVALID and never silences the identity by itself.
  - *Residual risks* (ADR-0012, R1 to R8). Between the theft of an op key
    and its declaration, the statements of the thief count (R1). The
    witnesses must be trusted, as above (R2). A presenter who withholds
    the rotation that replaced the witnesses reverts to the former ones:
    if `threshold` of them are hostile, or their keys stolen, they vouch
    for the former head (R3; WO-2, WO-8 and HO-3 limit it). The log before
    an adoption can be presented alone (R4, §9.3). Whoever holds m
    rotation keys controls the identity and its witnesses, and no rule
    picks a winner (R5; Rotation key theft, above). If the witnesses are
    unreachable for longer than `max_age`, every grant of the identity is
    INDETERMINATE at a current `at`; archival verification uses the bundle
    as it was verified, with its checkpoints, since a key event log later
    extended by a rotation that changes the witnesses makes the older
    checkpoints irrelevant (R6). Without gossip between witnesses, one can
    show different heads to different relying parties, which is detected
    only where both checkpoints meet (R7). A witness that was never given
    an event honestly keeps vouching for the state before it: delivery is
    the duty of the holder (R8, HO-3).
  - *Keys.* K7 and K9 clause 4 keep a witness key apart from the op keys
    of the chain that designates it, and from the rotation keys that the
    designating event commits to, so that one stolen hot key never both
    signs and vouches. A witness key that is an op key of another
    identity, or a rotation key that only an earlier event of the same
    chain committed to, is not detected; WO-8 forbids both.
- **Poisoning.** Anyone can add key events to a bundle. An element with an
  unsupported `alg` or of a reserved type makes the result INDETERMINATE
  (K4, K1). A dangling rotation naming an identity makes INDETERMINATE
  only the results that judge that identity (KS2). An authentic but
  unauthorized rotation chained to a real event makes the bundle INVALID
  (K9), as a junk consent does (RFC-0004 §13), and so does a second copy
  of an event the bundle already holds (K3). Anyone can also add witness
  checkpoints: one that fails a CP step, or repeats one the bundle holds,
  makes the bundle INVALID, one with an unsupported `alg` makes it
  INDETERMINATE (CP5), and one by a key that the tip does not designate
  has no effect (KF2), so only a designated witness can put an identity in
  conflict. None of these ever yields a false VALID. Assemblers drop such
  events and checkpoints, and whoever adds key events merges them by
  `event_id`, and checkpoints by `checkpoint_id` (§5.9).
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
  `identities` reports the tip that each judgement used. The checkpoints
  of a bundle are chosen in the same way: leaving some out can only cost
  freshness or hide a conflict (KF3), never make a stale identity fresh,
  and §9.3 bounds what a presenter gains by hiding a conflict.
- **Denial of service.** At most 256 key events per bundle or log, 9
  signatures per event, 8 commitments, 16 declarations and 256 seals per
  event: at most 2304 signature verifications and, with 8 witness keys per
  event, 37 239 `nextdigest` computations (§6.4, quadratic in the length
  of a chain), and resolution is linear in the number of events. At most
  256 witness checkpoints per bundle add 256 signature verifications
  (§6.5); KeyFresh is linear in the checkpoints of an identity, with one
  `event_id` lookup each. A key event envelope of either defined type has
  depth at most 4 (envelope → `payload` → `next` → `digests`, or
  `witnesses` → `keys`), so a bundle or a key event log reaches depth 6
  through such events; a bundle reaches depth 4 through a witness
  checkpoint; an element of a reserved type (K1) is bounded only by the
  depth limit of P1 (RFC-0006 §2.1).
- **Lifetime.** The limit of 256 key events per bundle is shared by every
  identity the bundle judges. An identity with a long history can only be
  judged in a bundle holding its whole chain from the inception, and a
  witness can only follow it while that chain fits in one log (WO-1).
  Witness checkpoints do not shorten key event logs; compaction of key
  event logs is required before 1.0 (ADR-0009). The limit of 256
  checkpoints per bundle holds one checkpoint by each of 8 witnesses for
  32 identities.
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
- **Visibility to witnesses, and of witnesses (AN-008).** A witness sees
  the whole key event log of each identity it follows: its op keys, its
  declarations, the number of its seals and the cadence of its rotations;
  commitments stay salted. A bundle shows the witness keys of a witnessed
  identity and when it was last witnessed, and identities that share a
  witness are linked by its key. A relying party that asks a witness for
  checkpoints reveals its interest in the identity; checkpoints that the
  holder includes in the bundles it hands out avoid it. Nothing requires a
  witness to be public.
- **Nonce quality.** Verifiers cannot check that a nonce was random. A
  predictable nonce lets others precompute an identity or test a guessed
  rotation key against a digest; generators MUST draw nonces from a
  cryptographically secure random source.
- **Small-order and non-canonical keys** are rejected so that no
  identifier can "verify" signatures it did not make, and so that all
  verifiers agree (rules 5–6, RFC-0006 §6.5).
- **Key types.** Only Ed25519 is defined. A new key type, including a
  post-quantum one, needs a new key event `type`, of the reserved family
  `warded.key-event.*`, and new tags where a construction changes (§5.8).

## 11. Operations (informative)

This section gathers, as checklists, what §5 to §10 imply for the holder
of a `did:warded` identity, and for a witness. It adds no rule.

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
send it to counterparties, and to the witnesses of the state it ends;
destroy the remaining rotation keys.

**Being witnessed** (§5.10, §5.11, §7.6). For the holder of a witnessed
identity:

- **HO-1.** Prefer a witnessed inception. No unwitnessed prefix of the log
  then exists (§9.3), and a verifier that predates `warded/0.8` cannot
  resolve the identity at all (K1).
- **HO-2.** To adopt witnesses on an existing identity, use a rotation
  that also names a new op key, and a hard rotation if the old key may
  survive. Statements by a key introduced at or after the adoption cannot
  be presented without the adopting rotation (KS3); those of an earlier
  key can, as `"unchecked"`.
- **HO-3.** Deliver every key event, before relying on it, to each witness
  that it designates and to each witness that its parent designates. The
  bound of §9.3 needs `n − t + 1` of the parent's witnesses; after a
  theft, deliver to all of them.
- **HO-4.** Choose a threshold below the number of witnesses, witnesses
  run by independent operators, and a `max_age` no longer than the longest
  acceptable withholding window (§9.3), that leaves the witnesses time to
  sign at least twice within it (WO-7). 86400 is a typical value.
- **HO-5.** Collect fresh checkpoints and put them in the bundles you
  assemble. The grants of a witnessed identity are INDETERMINATE at every
  verification time that no quorum of checkpoints covers: this is the
  price of being witnessed, as `check=status` has a price for a delegation
  (RFC-0003 §9).
- **HO-6.** Rotate out a witness that equivocates or that signs
  conflicting checkpoints (§10, Witnesses).
- **HO-7.** To stop being witnessed, publish a rotation of type
  `"warded.key-event"`, terminal to end the identity, and deliver it to
  the witnesses of its parent. A presenter who withholds it shows a tip
  that is still witnessed, and that goes stale (WO-2, WO-3).

**Running a witness** (§5.11, WO-1 to WO-9). A witness keeps, for each
identity it follows, the merged key event log and the last `head`,
`sequence` and `issued_at` that it signed. It receives key events over any
transport, merges them by `event_id`, runs VerifyKeyEvents on the
identity's log, and, if the verdict is VALID and the tip or its parent
designates it, stores the new state and then signs a checkpoint of the tip
at the current time. It signs again at least every `max_age / 2`, and
publishes its checkpoints in a file, a mailbox or a repository, as it
chooses. It needs neither a server nor the network.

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
- A rotation of a witnessed identity states its `witnesses` in full
  (§5.10, No inheritance): one built as a key event of type
  `"warded.key-event"` ends witnessing without a warning.

## 12. Version history

- `warded/0.8` (milestone M6, ADR-0011 and ADR-0012):
  - identifiers, key events of type `"warded.key-event"`, KeyState and
    InChain do not change, and K1–K9 give the same outcome as in
    `warded/0.6` and `warded/0.7` for every list of such events;
  - witnessed key events (§5.10, type `"warded.key-event.witnessed"`),
    accepted at K1, with witness keys checked at K2, K7 and the new K9
    clause 4; a `warded/0.6` or `warded/0.7` verifier notes them
    `E_UNSUPPORTED_KEY_EVENT`. The `nextdigest` bound becomes 37 239
    (§6.4);
  - witness checkpoints (§5.11, with the witness rules WO-1 to WO-9),
    their steps CP1–CP7 (§6.5) and code `E_DUPLICATE_CHECKPOINT`;
  - KeyFresh (§7.6), which RFC-0004 step C9b and RFC-0003 step C15.2 apply
    to grants, with codes `E_KEY_STATE_STALE` and `E_KEY_STATE_CONFLICT`;
    the `key_freshness` list (§7.5); and `key_revocation: "fresh"`
    (§9.4);
  - the withholding bound (§9.3), which discharges for witnessed
    identities the debt of ADR-0009 (decision D4), and its residual risks
    (§10, Witnesses);
  - §5.8 states the rule for later versions: the outcome of verifying a
    frozen format does not change, and a new format gets new tags only
    where a construction changes. It also records that RFC-0004 §4.1
    discharges the rest of the ADR-0008 D4 debt for agreements, and that
    statements are re-issued under each protocol version, never re-minted,
    which closes the seal part of the ADR-0009 debt by construction. A
    rotation that seals a statement re-issued under `warded/0.8` lists the
    new seal, so it is a new key event; inceptions, hence `did:warded`
    identifiers, do not change.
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
