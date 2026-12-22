# ADR-0009 — Identity rotation and recovery (M2b)

- Status: Accepted (2026-12-09, maintainer decisions D1–D6 and
  confirmations 1–12 below; specified in RFC-0002, RFC-0006, RFC-0004,
  RFC-0003 and RFC-0005, `warded/0.6`).
- Follow-up (2026-12-09): ADR-0010 (`warded/0.7`) answers the deferred
  row "Capabilities after rotation"; `did:warded` and key events are
  unchanged in `warded/0.7`, and nothing decided here changes.
- Follow-up (2026-12-10): ADR-0011 (`warded/0.8`) discharges the
  continuity debt for agreements and closes its seal part by construction
  (Debt recorded); key events are unchanged by it.
- Follow-up (2026-12-10): ADR-0012 (`warded/0.8`) specifies option B of
  decision D4, witness checkpoints (M2b.1): an identity can designate
  witnesses in a new key event type, and its grants then count only while
  its key state is fresh. Key events of type `"warded.key-event"` keep
  their outcomes.
- Follow-up (2026-12-10): ADR-0013 (`warded/0.8`) discharges the compaction
  of key event logs and the sharing of logs by reference, which this
  document required before 1.0 (Debt recorded): a verifier can supply key
  event logs and key snapshots beside the bundle.
- License of this document: CC-BY-4.0
- Handoff §18 questions addressed: 1 (exact identity model and recovery
  mechanism) and 11 (key compromise and historical signature handling)
  are answered for new identities. Question 12 (offline verification and
  revocation freshness) is answered in part: identity key state is
  verified offline, relative to the key events presented, and withholding
  is reported (`key_revocation: "unchecked"`) but not bounded; bounding it
  with witness checkpoints is planned as M2b.1 (D4).
- Related: ADR-0004 (signature profile, decision 5: `did:key`), ADR-0005
  (retroactive delegation revocation, the precedent for D2), ADR-0006
  (owner-key compromise was left to M2b), ADR-0007 (decision D1, inert
  events; decision D3, one `spec` value per verifier), ADR-0008 (decision
  D4, cross-spec continuity debt)

## Context

From `warded/0.1` to `warded/0.5` every actor was a `did:key`: an Ed25519
public key that is its own identifier (ADR-0004, decision 5). It cannot
rotate. Whoever loses the key loses the identity, whoever steals it
becomes the actor, and no verifier can tell a stolen key's signatures
from the owner's. Every result said so with `"key_revocation":
"unsupported"` (NEG-010). RFC-0003 §11.4 left key compromise to M2b,
ADR-0005 recorded that "compromise of a principal key is not addressed",
and ADR-0006 left owner-key compromise of the capability layer to M2b.
RFC-0002 promised that every `did:key` would stay valid.

The handoff asks (§18, questions 1, 11 and 12) for the identity model and
its recovery mechanism, for how historical signatures are judged after a
compromise, and for offline verification with explicit freshness. The
constraints of the project apply unchanged: verification is offline and
deterministic, with no network, registry or clock; INVALID depends only
on the bytes; two independent implementations (Go and a clean-room
TypeScript verifier) must agree on every vector; the `protocol/` code uses
the standard library only (ADR-0002).

Three facts shape every option:

- **No verified time exists.** Signers declare their own timestamps
  (AN-007), so a thief can backdate anything. Without third-party time
  evidence, "signed before the theft" and "signed after the theft with a
  backdated date" cannot be told apart, as ADR-0005 found for delegation
  revocation.
- **Withholding is undetectable offline.** A verifier sees only what it
  is given. A bundle can always omit the latest key event, exactly as a
  negotiation bundle can omit events (RFC-0005 §17).
- **Commitments made late can be raced.** A thief who obtains a key
  before its owner commits to a successor can commit first (Nostr NIP-41).

## Prior art

| System | Mechanism | Taken | Left |
|---|---|---|---|
| KERI (ToIP KERI 1.1; GLEIF vLEI in production) | Self-certifying identifier derived from an inception; hash-chained key event log; pre-rotation by digests of the next keys with a threshold; duplicity as a portable proof; anchoring of statements in events; witnesses, watchers, KAWA; CESR encoding | Self-certification, pre-rotation with a threshold, proof of possession of each new key, duplicity as evidence, seals in establishment events | CESR, witnesses gating events, KAWA, watchers, interaction events, superseding recovery, weighted thresholds, delegated identifiers: too large for two implementations in one milestone |
| `did:webvh` (formerly `did:tdw`) | JSON Lines log of DID document versions, JCS plus Ed25519 proofs, optional pre-rotation by key hashes, optional witnesses | JCS plus Ed25519 log entries, salted pre-rotation commitments | A host for history and discovery; `versionTime` asserted by the controller; DID documents and Data Integrity proofs (a second proof format beside the profile of ADR-0003 and ADR-0004) |
| `did:plc` | Operation log run by a directory server; a recovery key may override recent operations within 72 hours | The lesson: recovery windows need a trusted clock | The server and the clock |
| `did:key`, `did:peer` | The identifier is the key; static | Kept as the non-transferable form | — |
| Keybase | Per-user signature chains, paper keys, a Merkle root anchored in a blockchain | Paper keys as cold rotation keys | The server and the global anchor |
| Nostr NIP-26, NIP-41 | Delegation tokens; a proposed migration to a successor key committed after the fact | The lesson: a successor committed late can be claimed first by a thief | Late commitments |
| Sigstore | Short-lived certificates, a transparency log and timestamps; the signer's clock is never trusted | The lesson: never trust the signer's time | The log and certificate infrastructure |
| OpenPGP | Revocation certificates with reasons ("superseded" versus "compromised"), designated revokers | The split between soft and hard retirement, made positional here | Clock-based validity |
| Signal safety numbers | Trust on first use, no continuity across key changes | The lesson: continuity needs an authority committed in advance | — |
| Matrix cross-signing | A master key separate from device keys | Separate roles: a cold authority and a hot signing key | Server-side key backup |
| Certificate Transparency, tlog witnesses | Logs witnessed by independent parties against split views; completeness relative to a checkpoint | Reporting the tip of what was seen; witness checkpoints planned as M2b.1 | Mandatory logs |
| Social recovery (Shamir, Argent, ERC-4337 guardians) | Guardians hold shares or approve recovery, often after a delay | Guardians as ordinary holders of rotation keys; Shamir needs nothing from the protocol | Delays, which need a chain clock |

## Decision

1. **Two identifier forms.** `did:key` is unchanged and stays a
   non-transferable single-key identity forever (D6). `did:warded` is new:
   `"did:warded:"` followed by the lowercase hex of
   `H("warded/v1/key-event-id", P)`, with `P` the inception payload
   (RFC-0002 §2.2). It is self-certifying; no registry or resolver exists
   (D1).
2. **Key events.** An inception names one hot **op key** and commits, by
   digests salted with a random per-event nonce, to n cold **rotation
   keys** and a threshold m. A rotation is signed by at least m of its
   parent's rotation keys and by its new op key (proof of possession); it
   may declare earlier op keys **compromised** and carry **seals** of
   statements; a **terminal** rotation ends rotation, not signing
   (RFC-0002 §5.3, §9.6). Roles are separate and verified: a revealed
   rotation key never becomes the op key of the same event, no event
   commits to its own op key, a former op key of the chain never signs
   a rotation as a rotation key (D3; confirmation 7), and no rotation
   names as its op key a rotation key that an earlier state of its chain
   committed (no promotion; confirmation 11).
3. **Validation.** Steps K1–K9 (RFC-0002 §6) check each key event,
   resolve the chains order-independently, and check every resolved
   rotation against its parent. A defective key event is INVALID, except
   an element of a reserved type `warded.key-event.*`, which is noted
   `E_UNSUPPORTED_KEY_EVENT` (confirmation 8); a dangling one
   matters only when an identity it names is judged, or when a key event
   log is verified on its own (RFC-0002 §8).
4. **Judgement.** KeyState (RFC-0002 §7.1) judges a signature for a
   `did:warded` actor from the key's position in the presented key events
   and the declarations there: current, superseded or sealed counts (D2:
   a soft rotation keeps earlier keys counting, a hard rotation declares
   them compromised, and seals or re-signing keep their genuine statements
   counting); missing state, an unknown key, an unsealed compromised key or
   a key introduced after a fork is INDETERMINATE (designer choice 3).
   Grants need an ok judgement. A restriction (the `revoked` list of a
   status) applies in full under an ok judgement; otherwise, if the key is
   in the issuer's presented chain, it applies only to the delegations
   that the same key signed (confirmation 10).
5. **Placement.** RFC-0004 runs K1–K9 after A8 and judges delegations
   (D9, noted at C10 only when a chain reaches them), statuses (S8, noted
   only when the key is outside the issuer's presented chain) and
   self-signed consents (C9a), and notes a delegate that is an op key of a
   `did:warded` participant (C14a, `E_PARTY_KEY`); RFC-0005 runs K1–K9
   after N5 and judges events (V9), which are unestablished on a note.
   `signature.key` and delegation audiences stay `did:key`.
6. **Reporting.** `key_revocation` is computed (`"unsupported"` when a
   relied-on actor is a `did:key`, `"unchecked"` when all are `did:warded`;
   `"fresh"` reserved); `identities` reports the tip, fork and compromised
   keys of each judged identity; `key_basis` lists the statements that
   count by a superseded or sealed key (D4). VerifyKeyEvents verifies a
   key event log on its own (RFC-0002 §8).
7. **Versioning.** Key events carry no `spec` member; their format is
   fixed by their `type` and the `v1` tags, and every later verifier
   accepts them (D5). Later formats use a reserved type
   `warded.key-event.*`, which a `warded/0.6` verifier notes rather than
   rejects. Every other object moves to `warded/0.6`.

## Alternatives considered

Four complete designs were written independently and scored by three
reviewers (out of 10). The specified design is the first, with grafts
from the others (next section).

| Design | Scores | Fatal flaws found | Outcome |
|---|---|---|---|
| **minimal**: linear key event log, one hot op key and cold m-of-n rotation keys, ratification by re-signing | 7, 7.5, 7 | none | Base |
| **security**: statement seals, polarity of positive and negative statements, spec-free key events, explicit list of what VALID does not establish | 6, 6.5, 6 | none | Grafted |
| **keri**: KERI-like unified key roles (revealed next keys become signing keys), notes for every key-state problem | 4.5, 3.5, 4 | Revocations forgeable: a status signed by any fresh key for a victim's identity was noted, yet still entered `RevokedSet`, so anyone could make a victim's delegated consents `E_REVOKED`. Unified roles turned every guardian who helped a recovery into a signer able to consent alone for the user | Rejected; proof of possession, the nonce, VerifyKeyEvents and tip reporting grafted |
| **anchored**: key events carrying `spec`, witness-anchored heads, a sticky recovery tier, a `did:key` tombstone | 4, 3, 3 | `spec` inside key events changed every identity at each version bump (and capped an identity at 63 events); an unwitnessed recovery event could roll an identity's head back to a years-old state; a `did:key` tombstone could erase a key's whole M1 history | Rejected; the asymmetry of restrictions and grants, computed `key_revocation` and witness checkpoints (as D4 option B) grafted |

### Grafts

- From **minimal**: the establishment-only linear log; separate roles; a
  terminal rotation; ratification by re-signing (identifiers cover
  payloads); identities that survive version bumps; K steps after A8;
  the check against self-dealing through a participant's op key (now step
  C14a, `E_PARTY_KEY`); statuses signed by a compromised key keep their
  revocations and lose their freshness.
- From **security**: the split between positive and negative statements;
  statement seals in rotations, as batch ratification by cold keys that
  travels with the log; spec-free key events; the explicit list of what a
  judgement does not establish; `did:key`-only audiences; the analysis
  that counterparty receipts do not bound when a key was compromised.
- From **keri**: proof of possession for every new key; a random nonce in
  every key event; the standalone VerifyKeyEvents entry point; tip
  reporting modelled on RFC-0005 `heads`; the explicit list of KERI
  features left out.
- From **anchored**: restrictions apply on sight and grants need
  attribution, limited to keys proven in the issuer's chain;
  `key_revocation` computed in the vocabulary of `delegation_revocation`;
  witness checkpoints with `max_age`, kept as D4 option B.

## Challenges and their resolution

| Challenge | Resolution |
|---|---|
| A key absent from a terminated chain was INVALID (minimal) | INDETERMINATE `E_KEY_UNKNOWN` in every case (KS3): no INVALID depends on an event being absent |
| A key-reuse rule made authentic bytes added by a third party INVALID, and contradicted the migration advice (minimal) | Dropped across identities. Self-dealing is covered by step C14a (`E_PARTY_KEY`); compromise is declared per key, so an op key may persist across rotations. Within one chain, K9 clause 2 rejects a former op key that signs as a rotation key (confirmation 7) |
| Re-signing was the only ratification and spread poorly (minimal) | Seals in any later rotation travel with the log; re-signing stays a second path, with a rule that the re-signed copy replaces the old one (C5, D4, S3, V4) |
| A dangling rotation poisoned every bundle (minimal, keri) | A gap is reported only through KeyState, hence only for judged identities (as RFC-0005 G1) |
| Statuses noted for other reasons were unspecified (minimal); revocations were forgeable through noted statuses (keri, fatal) | A status whose key is not judged ok never counts for freshness; its `revoked` list counts only if `InChain(issuer, key)`, and then only for the delegations that key signed (confirmation 10): a stranger's key never qualifies. S8 notes such a status only when `InChain` fails (confirmation 5) |
| Unified roles made guardians hot signers (keri, fatal) | Separate roles, verified at K7 and K9 (`E_KEL_AUTHORITY`, `E_KEL`) |
| Interaction events let a hot-key thief launder forgeries or fork the identity (keri) | No interaction events: only cold rotation keys write to the log |
| `spec` inside key events changed every identifier at each bump (anchored, fatal); a version member checked after the schema (keri) | No version member at all; format fixed by `type` and tags (D5) |
| An unwitnessed recovery event rolled history back (anchored, fatal) | No sticky recovery tier (D3); no priority or witness ever resolves a fork; duplicity is reported |
| A `did:key` tombstone could erase M1 history (anchored) | Not adopted (D6) |
| Duplicity as INVALID gave anyone holding m rotation keys a kill switch (security) | INDETERMINATE, and only for keys introduced after the fork, following ADR-0007's rejection of equivocation-as-INVALID |
| Negotiation events by compromised keys were made inert (security) | Unestablished with a note: they take part in resolution but are never admitted, and inert stays reserved for authentic rule-breaking (confirmation 4). V9 runs in `event_id` order so that RFC-0005 §13 still holds |
| Self-dealing through a participant's op key used as a delegation audience | Step C14a, `E_PARTY_KEY` (INDETERMINATE): a key comparison relative to the presented key events, hence a note rather than `E_SCOPE` (confirmation 6) |
| Delegation issuers judged lazily through a new note channel (security) | D9 judges every delegation in array order, mirroring D6, but records its code without a note; C10 notes that code when a chain reaches the delegation, and keeps "uncounted, no note" for a delegation unusable at D6 (confirmation 5) |
| No way to end an identity (security) | A terminal rotation |
| Withholding is the default attack (all) | D4: tips, forks and compromised keys in `identities`, VerifyKeyEvents, `key_revocation: "unchecked"`, a SHOULD to fetch the latest key events; witness checkpoints planned (M2b.1) |
| Repudiation through retroactive declarations (all) | Stated in D2, RFC-0002 §9.2, RFC-0003 §11.3 and RFC-0005 §17; time evidence deferred |
| Lifetime of a key event log (all) | 256 key events per bundle, the budget below, and compaction required before 1.0; *done by ADR-0013 (`warded/0.8`)* |
| Identities with the same keys collided, and guardian sets were correlatable (minimal) | A random nonce in every key event; commitments salted with it |
| Rotation ceremonies, keychain backups, signing logs (product) | Guidance for the gateway (Consequences) |
| The same key as a `did:key` actor and a `did:warded` op key | Allowed; a declaration in the log never protects the `did:key` actor (RFC-0002 §4, §10) |

## Maintainer decisions (2026-12-09)

The maintainer chose the recommended option for every decision.

### D1: Identity model — self-certifying key event log carried in bundles

Chosen because it is the only option that keeps verification offline
with no infrastructure, uses only existing primitives (SHA-256, Ed25519,
`warded-jcs-v1`), and leaves a hot-key thief unable to rotate. It keeps
`did:webvh`'s good ideas (JCS plus Ed25519, salted pre-rotation) without
its host dependency.

Rejected:

- **A web-anchored `did:webvh` log**: closer to an existing standard and
  discoverable over HTTPS, but it needs a host for history and freshness,
  `versionTime` is asserted by the signer, and DID documents with Data
  Integrity proofs add a second proof format beside the profile of
  ADR-0003 and ADR-0004.
- **Full KERI with witnesses**: the most mature duplicity and recovery
  machinery, but CESR, witnesses, KAWA and watchers are far too large for
  two independent implementations in one milestone.
- **Keep `did:key` only**: costs nothing, but rotation and compromise
  stay impossible and questions 1 and 11 stay open.

### D2: Judging signatures — declared compromise, sealed survivors

A routine (soft) rotation leaves earlier keys counting as superseded; a
hard rotation declares any earlier op key compromised, retroactively, and
the statements that key signed stop counting unless sealed or re-signed.
Chosen because it follows the ADR-0005 reasoning for retroactive
revocation (without time evidence, before and after cannot be told apart)
and is the only offline-deterministic option that separates routine
rotation from an incident. Anchors can later add "compromised but anchored
before the declaration still counts" without changing this rule.

Rejected:

- **Every rotation retires history**: closes the soft-rotation hole, but
  every routine rotation breaks long-lived agreements unless everything is
  sealed.
- **Compromise never retroactive**: old signatures always count; with no
  proof of time the thief backdates freely, so a declaration protects
  almost nothing.
- **Require third-party time anchors** (TSA or transparency-log proofs):
  bounds backdating and repudiation, but adds external trust roots, ASN.1
  or log-proof parsing in both verifiers, and infrastructure. This is
  evidence work.

### D3: Rotation authority — cold m-of-n rotation keys

Chosen as the smallest model with no takeover race and no clock; guardian
quorums fit it naturally, and recovery tiers or delegators can be added
later as new event types without changing any identifier.

Rejected:

- **A sticky recovery tier**, whose event beats rotations at the same
  parent (`did:plc` without the clock): recovers even from stolen rotation
  keys, but is an absolute root able to rewrite years of history, and a
  thief can install one where none exists.
- **KERI unified key roles**: fewer concepts, but guardians who helped a
  recovery can then consent for the user (NEG-003).
- **Recovery through an organisation delegator**: suits employees, but
  recursive key event log verification makes the surface much larger.

### D4: Withholding — report tips, no freshness in `warded/0.6`; witness checkpoints planned as M2b.1

Results are relative to the key events presented. Each judged identity's
tip, fork and compromised keys are reported, `key_revocation` is
`"unchecked"`, and relying parties compare tips with key event logs
obtained elsewhere (VerifyKeyEvents). Chosen to keep M2b small and
implementable twice while staying explicit (NEG-010). Witness
configuration would live in establishment events, so existing identities
can adopt it at their next rotation without re-incepting; the value
`"fresh"` is reserved now.

Rejected for now:

- **Optional witness checkpoints now** (option B): an identity names
  witnesses and a `max_age`, and its signatures then need a fresh
  witness-signed checkpoint of the presented tip, a copy of the RFC-0003
  §9 freshness rule. It bounds withholding as `check=status` does, but
  adds one object, one step that reads `at`, about 20 vectors, and witness
  operations nobody runs yet. Planned as M2b.1. *Note (`warded/0.8`, M6):
  specified by ADR-0012, with a rule for a checkpoint that names an event
  the bundle lacks.*
- **Mandatory witnesses for everyone**: the strongest bound, but it
  contradicts the rule against mandatory infrastructure and fails when
  witnesses are unavailable.

### D5: Versioning of key events — spec-free, tags fix the format

RFC-0006 §5 already says that `v1` tags name constructions, not protocol
versions. Key events and key event logs carry no `spec` member; every
verifier of `warded/0.6` or later accepts them unchanged; a later format
uses a new `type` and new tags (RFC-0002 §5.8). The single-spec rule of
ADR-0007 D3 keeps governing every other object. *Note (`warded/0.8`, M6):
decision M6-2 (ADR-0011, ADR-0012) reads this as: a later format uses a new
`type`, and new tags where a construction changes; what is frozen is the
outcome of verifying a format, not the text of its steps. Witness
checkpoints carry no `spec` either.*

Rejected:

- **An own version member** (`"kel": "warded-kel/1"`): the same survival,
  but one more member and a rule that it is checked before the schema.
- **Carrying the bundle `spec` value**: uniform with every other object,
  but each bump would change every `did:warded` identifier, extending the
  ADR-0008 D4 debt to identities and defeating rotation's purpose.

### D6: Existing `did:key` identifiers — static forever, no link

`did:key` is unchanged: no link, no tombstone, no upgrade. A holder MAY
use its existing key as the first op key of a new `did:warded`; nothing
interprets this. Chosen for zero new surface, the kept promise, and the
absence of any race. Provenance links belong with EPIC 5 participant
replacement, which RFC-0004 A7.4 currently forbids.

Rejected:

- **A reported provenance link** (an inception names a `did:key` it
  succeeds, signed by both): continuity is visible but grants nothing,
  and a thief can claim succession first.
- **A self-signed `did:key` kill switch** (a tombstone that makes all its
  signatures INDETERMINATE): gives M1 users a way to disown a stolen key,
  but a thief, or a regretful owner, can erase the key's whole history at
  once.
- **In-place upgrade to a key event log** (a `did:key` becomes rotatable
  when a log names it): the thief can upgrade first (NIP-41), and
  withholding the log makes the key look static forever.

## Designer choices (not maintainer decisions)

The following choices were made by the designers of the specification,
not by the maintainer, who may override any of them. Each is listed with
its reason and the section of RFC-0002 that states it.

1. **One op key per state** (§5.4, §5.7). Statements signed by a
   threshold of keys need a second signature syntax; devices use RFC-0003
   delegations instead (deferred below).
2. **`did:key` audiences only** (§3.3, RFC-0003 §4.1). VerifyChain
   compares audiences with signer keys as strings; a `did:warded` audience
   needs a second key lookup (deferred below).
3. **Compromise, duplicity and unknown keys are INDETERMINATE** (§7.1,
   §9.5). They depend on which key events are presented, and a withheld
   rotation or branch can change them, while INVALID depends only on
   defects of the bytes.
4. **Key event defects are INVALID, with no inert category** (§6.1),
   except the unsupported `alg` (K4) and the reserved types (K1, point 8),
   which are noted: a defective key event is a defect of the bytes, an
   unsupported one is not.
5. **Compromise is declared per key** (§5.3, K9 clause 3), not per state
   or per period: a hard rotation may name any earlier op key, and an op
   key may persist across rotations.
6. **A terminal rotation exists** (§5.3, §9.6), so that rotation can be
   ended without destroying keys.
7. **Nonce-salted commitments** (§5.5): identities with the same keys stay
   distinct, and a digest reveals nothing about its rotation key until the
   key signs (AN-008).
8. **Seals only in rotations** (§5.4): only cold rotation keys write to
   the log, so a thief of a hot key cannot seal its forgeries.
9. **Notes tied to judged identities** (§7.1): a gap or a fork matters
   only for the identities a result judges; only the notes of K1 and K4
   concern any element.
10. *Withdrawn.* The designer had accepted a promoted rotation key (a
    rotation naming as its op key a rotation key that an ancestor of its
    parent committed), with a holder-side SHOULD NOT, and left a check to
    the maintainer. The maintainer rejected promotion instead: K9 clause 3
    fails `E_KEL` (confirmation 11).

## Explicit statements

1. **Forged signatures for a `did:warded` actor are INDETERMINATE, not
   INVALID.** For a `did:key` actor, a signature by another key is
   `E_SIGNER_MISMATCH` (INVALID), as before. For a `did:warded` actor, a
   signature by a key that the presented key events do not contain is
   `E_KEY_UNKNOWN` (INDETERMINATE), because a withheld rotation could
   introduce that key and INVALID must depend only on the bytes
   presented. A forgery therefore never yields VALID, but it can no longer
   be shown to be a forgery offline: it is "not established". Defective
   key events remain INVALID. RFC-0005's reading of an inner INVALID
   (other than `E_REVOKED`) as a defective bundle stays true. Key state
   alone never makes a bundle INVALID, with one exception by design: the
   `revoked` list of a revocation status whose key is in the issuer's
   presented chain counts for the delegations that the same key signed,
   even after that key is declared compromised, so it can still make a
   chain `E_REVOKED` (RFC-0002 §1, §7.4; confirmation 10). A key outside
   that chain revokes nothing. Which statuses revoke what therefore
   follows the key events presented: withholding or adding authentic key
   events can turn a result into INVALID `E_REVOKED`, or back
   (confirmation 12).
2. **Repudiation is possible and visible.** The rotation authority of a
   `did:warded` identity can declare its genuine op key compromised, and
   so can whoever gathers m rotation keys of any of its past states
   (RFC-0002 §10, Retired rotation keys); every unsealed statement that
   key signed then stops counting, including self-signed consents
   (RFC-0003 §11.3) and negotiation events. The declaration is visible in
   `identities[].compromised` of every result that applies it. It cannot
   be prevented until third-party time evidence exists (deferred).
   Counterparties that need durable commitments obtain a seal of the
   statement in a rotation they hold, which holds unless m rotation keys
   of an earlier state survive, keep the latest key events of the actors
   they rely on, and watch `identities[].compromised` (RFC-0002 §10): this
   makes repudiation visible and sealed statements durable, not
   repudiation impossible.
3. **M2b does not protect existing agreements.** A `did:key` stays
   static: its compromise still cannot be expressed, and a `did:key`
   participant cannot be replaced by a `did:warded` one in an amendment
   (RFC-0004 A7.4). An agreement benefits from rotation only if it is made
   anew with `did:warded` participants (it may list the old agreement in
   `origin`). Participant replacement is EPIC 5.

## Clarifications made while specifying

Each resolves an ambiguity of the design conservatively; none changes D1–D6.

1. **Step names.** The status step is S8 (S1–S7 already existed; the
   design called it S9). The consent step is C9a, so that C10–C15, which
   RFC-0003 and many vectors name, keep their numbers. The negotiation
   step is V9. The container check of VerifyKeyEvents is L1.
2. **Where the steps run.** K1–K9 run on every bundle, even one with no
   `did:warded` actor, and validate every key event. D9 and S8 run for
   every delegation and status, used or not, as D6 and S5 do, so
   `identities` reports their issuers; but D9 records its code without a
   note (C10 notes it when a chain reaches the delegation), and S8 notes
   only when the status key is outside its issuer's presented chain. An
   unused delegation of a `did:warded` issuer whose key events are absent
   therefore leaves the result VALID (confirmation 5).
3. **`key_revocation` on INVALID and halted runs** is `"unsupported"`, as
   in `warded/0.5` (confirmation 1).
4. **VerifyKeyEvents.** A dangling rotation makes the result
   INDETERMINATE (`E_KEL_MISSING`) even when its identity has no resolved
   inception (confirmation 2); `identities` is `null` on INVALID; the log
   object is closed, has no `spec` and holds 0–256 key events; error
   precedence is the K1 notes (`E_UNSUPPORTED_KEY_EVENT`), then the K4
   notes (`E_UNSUPPORTED_ALG`), then `E_KEL_MISSING`, then
   `E_KEL_DUPLICITY`. RFC-0002 §8 tabulates its codes.
5. **`key_basis`** lists every distinct ok(superseded) and ok(sealed)
   judgement of the run, sorted by actor, then key, then basis
   (confirmation 3). ok(current) judgements and `did:key` signatures are
   not listed.
6. **`identities`** lists every `did:warded` on which KeyState was
   called, including issuers of delegations and statuses that are not
   participants. An
   identity with no resolved inception is reported with `null` tip,
   sequence, terminal and fork and `[]` compromised keys.
7. **Outer and inner key events are independent.** The key events of a
   negotiation bundle are used only for its events; each embedded bundle
   uses its own, so an embedded result always equals the standalone one.
8. **Relied-on actors** have one normative definition (RFC-0002 §9.4):
   in RFC-0004, the participants in `valid_consents`, self-signed or
   delegated; in RFC-0005 (outer result), the actors of the established
   events. Delegates (the audiences of delegation links, hence the issuers
   of non-root links and the signers of delegated consents) are never
   relied-on actors: they are `did:key` keys whose compromise is covered
   by delegation revocation (`delegation_revocation`). With no relied-on
   actor, `key_revocation` is `"unsupported"`.
9. **Order of notes in RFC-0005**: K1 then K4 (each in `key_events`
   order, appended once every key event was checked), V6 (`events`
   order), V9 (`event_id` order), G1, O4. G1 adds no note for an event
   whose ancestor is unusable at V6; an event noted at V9 is unestablished
   and takes part in resolution (confirmation 4).
10. **Depths.** An RFC-0004 bundle reaches depth 6 through `key_events`
    (8 when embedded); a negotiation bundle's own key events reach depth
    6; a key event log reaches depth 6. All stay far below 32, except a
    key event of a reserved type, which only P1 bounds (confirmation 8).
11. **The VerifyChain context** gains the op keys of the `did:warded`
    participants, for step C14a. Since every non-root issuer is a
    previous audience, hence a `did:key`, a `did:warded` issuer below the
    root fails C11 (`E_AUTHORITY_CHAIN`).
12. **Terminal rotations** may carry `compromised` and `seals`. They end
    rotation, not signing and not history: the last op key counts as
    superseded unless it is declared compromised, and a terminal rotation
    SHOULD declare every op key that may survive (RFC-0002 §9.6). A MUST,
    or an implicit declaration of the last op key, was not adopted: it
    would disown every genuine statement of a key retired in good order,
    or force its holder to seal all of them.
13. **The same key in two actors.** A key may be a `did:key` actor and an
    op key of a `did:warded`; a declaration in the identity's log never
    affects the `did:key` actor. A `did:warded` counterparty entry matches
    only the same `did:warded` participant.
14. **Test vectors.** A new `keys/` category holds key event logs for
    VerifyKeyEvents; its descriptors have no `verification_time`, since
    the entry point takes no `at`. The test keys of M2b (`alice-op-1`,
    `alice-rot-1`, …) are derived by the existing rule; `keys.json` keeps
    listing `did:key` identifiers only, since a `did:warded` identifier
    depends on an inception, not on a name. The file `keys.json` (test
    identities) is unrelated to the `keys/` category, and neither is
    renamed. As at the `warded/0.5` bump,
    vectors that exercise the previous protocol version gain `warded/0.5`
    variants beside the existing ones, and vectors that used the next
    value (`warded/0.6`) move to `warded/0.7` (`testvectors/README.md`).
15. **Budget.** A typical rotation (three commitments, three signatures)
    is about 1.2 KB; 256 such events about 300 KB; a rotation with 256
    seals about 19 KB, and about 13 000 seals fit in a 1 MiB bundle
    (RFC-0002 §10, Seal capacity). The 256-event limit is shared by every
    identity a bundle judges. A run computes at most 2304 signature
    verifications and 35 191 `nextdigest` values (RFC-0002 §6.4), most of
    them for the no-promotion check, quadratic in the length of a chain
    (confirmation 11).
16. **Status of this ADR.** Accepted, because D1–D6 are final, although
    the design plan proposed "Proposed".
17. **Order inside K1–K9.** K8 and K9 start only after K1–K7 have run for
    every element; K5 checks every signature of an element before K6
    verifies any; K9 examines resolved rotations in array order, all
    three clauses for one rotation before the next, so the first failing
    rotation in array order decides the code.
18. **Overlapping key-state conditions** are decided by the first
    matching rule of KeyState; RFC-0002 §7.1 tabulates the overlaps (for
    example a gap hides an unknown key, and a key introduced after a fork
    is reported as duplicity even when its branch declares it).
19. **Copies of a key event.** Two copies of one key event share their
    payload and may differ in their signatures. Assemblers keep a copy
    that passes K1–K7 and, if they include its parent, K9 clause 2;
    whoever adds key events to a bundle merges them by `event_id`,
    because a second copy is `E_DUPLICATE_KEY_EVENT` (RFC-0002 §5.9).
20. **Seals cover `spec`.** A seal covers a statement's payload, `spec`
    member included, so a statement issued again under a later protocol
    version needs a new seal (RFC-0002 §5.8; debt below).
21. **Operations.** RFC-0002 §11 (informative) gathers the procedures
    implied by the rules: inception, soft and hard rotation, recovery,
    decommissioning, retiring rotation keys, and the pitfalls.

## Maintainer confirmations (2026-12-09)

Points 1 to 3 were raised while specifying, and points 4 to 10 by the
review of the specification (2026-12-09). The maintainer confirmed each
on 2026-12-09: points 1 to 9 with the recommended option (A), which the
specification already implemented, and point 10 with option (B), which
changes a consequence of D2 as it was first presented (polarity, RFC-0002
§7.4) and is now applied. Points 11 and 12 were decided by the maintainer
later on 2026-12-09, once both verifiers implemented the specification:
point 11, which designer choice 10 had left open, with option (B), which
adds a check to K9 clause 3, and point 12, a consequence of point 10,
with option (A), which documents it. None of them changes D1–D6
otherwise. The alternatives are kept for the record.

1. **`key_revocation` on INVALID or halted runs: (A).** Always
   `"unsupported"`, like the other fields that are not computed on such
   runs: a failed run relies on nothing. Rejected: (B) computing it from
   the consents or events counted before the failure, which would make a
   partial computation part of conformance.
2. **A gap for an identity without a resolved inception in
   VerifyKeyEvents: (A).** INDETERMINATE `E_KEL_MISSING`, since a key
   event log that holds a rotation of an identity without its inception
   is incomplete; this fails safe and matches KS1 and KS2. Rejected: (B)
   ignoring it because no identity of the log is affected, which reports
   VALID for a log made only of dangling rotations.
3. **Scope of `key_basis`: (A).** Every ok(superseded) and ok(sealed)
   judgement of the run: simpler to implement identically twice, and it
   shows everything the run accepted by a non-current key. Rejected: (B)
   only judgements on objects that contribute to counted consents
   (RFC-0004) or established events (RFC-0005), which needs a dependency
   analysis of chains and statuses.
4. **Negotiation events whose key is not judged ok (V9): (A).**
   Unestablished: noted, never admitted and not inert, but they take part
   in resolution, so their descendants are resolved and judged on their
   own; a descendant is affected only when its admission needs such an
   event (a body reference, or the actor's `join` for `Member`), as for an
   inert event. This confines a key-state problem to the actor's own
   events and to the events that need them (ADR-0007, decision D1).
   Rejected: (B) unusable events that take no part in resolution, as first
   specified, under which one declaration, or one missing key event of one
   actor, removes every later event of every other member from the
   record.
5. **When D9 and S8 note: (A).** D9 judges every delegation and records
   its code without a note, and C10 notes that code only when a chain
   reaches the delegation; S8 notes only when the status key is outside
   its issuer's presented chain, and otherwise the status silently stops
   giving freshness while its `revoked` list counts for the delegations
   its key signed (confirmation 10; C15 reports `E_REVOCATION_STALE` where
   a chain needs that freshness). A key-state problem is reported where it
   changes a consent, as C10 does for a missing link; the cost is that C10
   has several INDETERMINATE codes. Rejected: (B) D9 and S8 noting every
   element, used or not, as D6 and S5 do, under which an unused delegation
   of a `did:warded` issuer, which anyone can add, makes a result
   INDETERMINATE, and an old status signed by a key declared since then
   blocks a bundle whose fresh status counts.
6. **A delegate that is an op key of a `did:warded` participant: (A).** A
   new step C14a, after C14, notes `E_PARTY_KEY` (INDETERMINATE); C13
   compares audiences with participant actors only, as in `warded/0.5`.
   Rejected: (B) an op-key clause in C13 (`E_SCOPE`, INVALID), as first
   specified, under which an INVALID verdict rests on a key-state
   judgement and adding an authentic rotation of a participant, which
   anyone can do, turns a VALID bundle into an INVALID one; (C) dropping
   the clause, which leaves the self-dealing case of RFC-0003 §7.7 open
   for `did:warded` participants.
7. **A former op key revealed as a rotation key: (A).** K9 clause 2 fails
   `E_KEL_AUTHORITY` when a revealed rotation key is the `key` of an event
   in `Anc(R)` (RFC-0002 §5.7 rule 4), at the cost of one comparison per
   signature. Rejected: (B) a SHOULD only, as first specified, under which
   a thief of a former op key committed as a rotation key needs fewer
   cold keys to rotate, declare a compromise or fork.
8. **Key events of a later format: (A).** The type family
   `warded.key-event.*` is reserved: a `warded/0.6` verifier notes such
   an element `E_UNSUPPORTED_KEY_EVENT` at K1 and never uses it, and the
   notes of K1 and K4 are appended once every element was checked, those
   of K1 first, so that the first note does not depend on the order of the
   key events. Rejected: (B) `E_SCHEMA` for every other `type`, with D4
   amended so that witness configuration (M2b.1) lives outside the key
   event log; (C) `E_SCHEMA`, with `warded/0.6` assemblers dropping key
   events of later formats. Under B or C, the first identity that adopts
   witness configuration makes every bundle holding its log INVALID for
   every `warded/0.6` verifier.
9. **Key events presented only in the outer negotiation bundle: (A).**
   Documentation only: outer key events never apply to embedded bundles
   (RFC-0005 §3 P-d: an embedded result equals the standalone one);
   assemblers add a declaration to every embedded bundle that judges the
   identity, and a consumer that holds newer key events than a candidate's
   `identities` adds them to its embedded bundle and verifies again before
   relying on ACCEPTED (RFC-0002 §5.9, RFC-0005 §7.2, §11.2). A vector
   pins it: the candidate stays ACCEPTED while the outer `identities`
   shows the compromise. Rejected: (B) an outer cross-check note
   `E_KEL_STALE`; (C) demoting the candidate's status. Both make a
   candidate's outcome depend on material outside its bundle, which
   RFC-0005 §3 P-d excludes, and B makes the whole record INDETERMINATE
   for a fact about one candidate. *Note (`warded/0.8`, M6): an embedded
   result equals the standalone one with the same `at` and the same
   supplied key history (ADR-0013). A declaration that the verifier
   supplies therefore reaches every embedded bundle; one that only the
   outer bundle holds still reaches none.*
10. **Revocations signed by a key that is not judged ok: (B).** The
    `revoked` list of a status whose signing key is not judged ok for its
    issuer (declared compromised, unknown, after a gap, introduced after a
    fork) but is in the issuer's presented chain counts only for the
    delegations whose `signature.key` equals the key of that status: a key
    can always withdraw what it granted, not what other keys granted. A
    status judged ok keeps revoking every delegation of its issuer, and a
    key outside the issuer's presented chain revokes nothing. After a hard
    rotation, the owner seals or re-signs, with a key that counts, the
    genuine revocations its declared key made of other keys' delegations
    (RFC-0002 §7.4, §10, §11; RFC-0003 §8, §12; RFC-0004 S8). This keeps
    what motivated polarity (a delegation signed by a stolen key can always
    be revoked, by that key or by a key that counts, and a stranger's key
    revokes nothing) and removes the permanent denial of service; its cost
    is one key comparison when building `RevokedSet` and some sealing or
    re-signing after a hard rotation. Vectors pin both sides: a status of
    a declared key revokes a delegation that key signed, and does not
    revoke a delegation signed by another key. Rejected: (A) the
    `revoked` list counting whenever its key is in the issuer's presented
    chain (`InChain`), even after that key is declared compromised, as
    first specified, under which a thief of an op key, or anyone holding
    an op key that survives, can revoke every delegation of the issuer
    whose `delegation_id` it learns, past or future, for good, with no
    remedy other than issuing new delegations, which stay exposed.
11. **A rotation key named as a later op key (promotion): (B).** K9
    clause 3 fails `E_KEL` when a rotation names as its op key a key that
    an event of `Anc(R)`, the inception included, committed as a rotation
    key, revealed or not: `nextdigest(R.key, A) ∈ A.next.digests`
    (RFC-0002 §5.7, no promotion; §6.3). A key that the parent committed
    already fails rule 2 of clause 2 (`E_KEL_AUTHORITY`), since the new
    op key signs the rotation. A thief of an op key alone therefore signs
    no rotation from any state of the chain that introduced that key: no
    earlier state committed it (no promotion) and no later rotation
    accepts it as a rotation key (rule 4, point 7), so the thief can
    neither fork the identity, declare a compromise, seal nor terminate
    it from that chain (RFC-0002 §10, Op key theft). Commitments made on
    another branch are not checked: a key named as op key on one branch
    and committed as a rotation key on another can sign a rotation of
    that other branch, but only once the rotation keys have forked the
    identity themselves, and every key introduced after the fork is then
    already `E_KEL_DUPLICITY`. The cost is one `nextdigest` per ancestor
    of each rotation: at most 35 191 per run instead of 2560, a quadratic
    bound reached by a single chain of 256 events (RFC-0002 §6.4). Vectors
    pin it: `keys/promotion` and `agreement/kel-promotion` (a rotation
    naming a rotation key that the inception committed and no rotation
    revealed: INVALID `E_KEL`); `keys/promotion-thief-fork` and
    `agreement/kel-promotion-thief-fork` (the thief's rotation, listed
    first, is accepted on its own, and the promotion then fails
    `E_KEL`); `keys/k9-promotion-non-parent-ancestor` (a key that the
    grandparent committed and the parent revealed) and
    `keys/k9-promotion-never-revealed` (a key that the inception
    committed, three events up, and no rotation revealed), both `E_KEL`;
    `keys/k9-promotion-other-branch` (a key that only another branch of
    a fork committed: INDETERMINATE `E_KEL_DUPLICITY`, not `E_KEL`) and
    `keys/k9-promotion-terminal-ancestor` (a key that an ancestor
    committed above a terminal rotation of `Anc(R)`, which commits to
    nothing: `E_KEL`). Rejected: (A) accepting a promotion, with holders
    told that they SHOULD NOT promote, as first specified (designer
    choice 10), under
    which the promoted op key stays a rotation key of an earlier state,
    so that a thief of that hot key can, with the rest of that state's
    threshold (alone if it is 1), fork the identity from that state,
    declare compromised any op key up to the fork or terminate it, and a
    verifier shown only that branch sees it as the chain.
12. **Withholding or adding key events can flip `E_REVOKED`: (A).**
    Accepted and documented. Under point 10, a status whose key is in its
    issuer's presented chain but not judged ok revokes only the
    delegations its key signed, a status judged ok revokes every
    delegation of its issuer, and a key outside the presented chain
    revokes nothing. Withholding or adding authentic key events can
    therefore flip a result between VALID (or INDETERMINATE) and INVALID
    `E_REVOKED`, in both directions: withholding the declaration, fork
    branch or dangling rotation that keeps the status's key from being
    judged ok, or adding a rotation that seals the status or introduces
    its key, makes the status revoke every delegation of its issuer, and
    the reverse makes it revoke less. `E_REVOKED` thus follows the key
    events presented, like every key judgement (RFC-0002 §1, §9.3, §10;
    RFC-0003 §12; RFC-0004 §9.1, §13; RFC-0005 §17); a relying party
    making a current decision obtains the issuer's latest key events
    itself. A vector pins it: `agreement/kel-added-rotation-revokes` is
    `agreement/kel-revoking-status-own-key` (VALID) with an authentic
    rotation added that seals the status, and is INVALID `E_REVOKED`.
    Rejected: (B) changing polarity again to avoid it. Whether a status's
    key belongs to its issuer can only be judged from the key events
    presented, so any rule under which a `did:warded` status revokes
    anything depends on them; option (A) of point 10 removes only the
    flips that declarations, forks and seals cause, at the cost of its
    permanent denial of service.

## Editorial choices recorded

- RFC-0002 is rewritten. The text of rules 1–6 is unchanged; the former
  §5 (security considerations) is now §10.
- RFC-0004 §8.4 is renamed "Agreement and key events" and RFC-0005 §9.4
  "Genesis and key events" instead of renumbering subsections.
- RFC-0004 §14.1 and RFC-0005 §21.1 are new; the former RFC-0004
  §14.1–§14.4 are now §14.2–§14.5 and the former RFC-0005 §21.1–§21.2 are
  now §21.2–§21.3. References in `spec/README.md`, ADR-0005, ADR-0007,
  ADR-0008 and `testvectors/README.md` are updated; historical text keeps
  its wording.
- ADR-0004 (decision 5), ADR-0005 (question 11 and its list of deferred
  items) and ADR-0006 (owner-key compromise) carry a note pointing here.
- `docs/PROJECT_HANDOFF.md` §18 (questions 1, 11 and 12) and the
  warded-mcp threat model are not changed by this ADR; the maintainer
  updates them.
- RFC-0002 gains an informative §11 (Operations), and its version history
  is now §12.
- `interop/ts-verifier/` (its README and unit tests) still describes
  `warded/0.5` and cites section numbers from before this change (for
  example RFC-0004 §14.1 for the move to `warded/0.5`, now §14.2). This
  ADR does not touch `interop/`; those references are updated with the
  M2b implementation (Consequences).

## Deferred items

| Item | Milestone or condition |
|---|---|
| Witness checkpoints with `max_age`: positive freshness of key state modelled on RFC-0003 §9, adopted by an identity at its next rotation; the value `"fresh"` of `key_revocation` | M2b.1; *answered by ADR-0012 (`warded/0.8`)* |
| Third-party time evidence (RFC 3161 tokens, transparency-log inclusion, receipts countersigned by a counterparty) as a source of seals: "compromised but anchored before the declaration still counts"; durability of consents against repudiation | Evidence work (ADR-0005, questions 11 and 12) |
| `did:warded` delegation audiences and delegated signers (a second key lookup in VerifyChain) | Later |
| Several op keys per state; statements signed by a threshold (consent by k-of-n officers) | Later |
| Identities delegated by an organisation, a sticky recovery tier, weighted thresholds | Later, each with its own ADR |
| Compaction or checkpoints of key event logs, and logs shared by reference across bundles | **Required before 1.0**; *done by ADR-0013 (`warded/0.8`): key snapshots, and key event logs that the verifier supplies beside the bundle* |
| A provenance or successor link from a `did:key` to a `did:warded`; participant replacement in an amendment (RFC-0004 A7.4) | EPIC 5 |
| New key types, including post-quantum keys (a new key event `type` of the reserved family `warded.key-event.*`, and new tags where a construction changes) | Later |
| Selective disclosure of key events; publication and discovery (a well-known file, export to `did:webvh`), which are transport | Later; not in the protocol |
| Interaction events and superseding recovery (they give hot keys a write path into the log) | Rejected for `warded/0.6` (a later ADR may reconsider) |
| Cross-spec continuity for agreements (ADR-0008 D4 debt) | Before 1.0; *done by ADR-0011 (`warded/0.8`)* |
| Gateway work in warded-mcp: a durable signing log, the rotation ceremony and guardian guidance, op keys outside backed-up keychains, pushing rotations to counterparties, publishing key event logs | Product work |
| Capabilities after rotation | M5 (ADR-0006); *answered by ADR-0010 (`warded/0.7`): resource delegations of a `did:warded` owner are judged against the key events of the request bundle (RFC-0004 D9 and S8, RFC-0007 §8.5), like any delegation* |

## Debt recorded

- **Lifetime of key event logs.** An identity is judged only in a bundle
  that holds its chain from the inception, and the 256-event limit is
  shared by every identity a bundle judges, within the 1 MiB input (budget
  in clarification 15). A seal-heavy or frequently rotated identity, or a
  bundle with many identities, exhausts it long before the identities
  expire. Compaction or checkpoints, and logs shared by reference, are
  **required before 1.0**. *Note (`warded/0.8`, M6): discharged by
  ADR-0013. A verifier supplies the history as key event logs or as a key
  snapshot, once for a bundle and every bundle embedded in it. What
  remains: a run judges an identity from at most about 2048 key events
  (RFC-0002 §9.7).*
- **Withholding of key events** is unbounded until witness checkpoints
  exist (M2b.1, D4); it can also flip a result to or from `E_REVOKED`
  (confirmation 12). *Note (`warded/0.8`, M6): ADR-0012 bounds it for the
  grants of an identity that designates witnesses, by the maximum age it
  chose. What remains is recorded there: risks R1 to R8, among them the log
  before an adoption, the outer record of a negotiation, the effect on
  `E_REVOKED`, and every identity without witnesses.*
- **Continuity across versions.** Spec-free key events (D5) are the first
  instalment of the ADR-0008 D4 debt, for identities only: a
  `did:warded` identifier survives every later bump. Agreements still
  have to be re-minted at each bump, and that debt remains due before 1.0.
  Seals share it: a seal covers a statement's payload, `spec` included,
  so a statement re-minted under a later version needs a new seal or a
  key that counts (RFC-0002 §5.8). *Note (`warded/0.8`, M6): ADR-0011
  discharges the agreement part (carry-forward amendments, RFC-0004
  §4.1). The seal part is closed by construction: statements are
  re-issued under each protocol version, never re-minted, so no seal is
  expected to carry over; a rotation seals the re-issued statements it
  must keep counting (RFC-0002 §5.8).*
- **Seal capacity.** At most 256 seals per rotation and about 13 000 per
  bundle (RFC-0002 §10): a holder that must seal much history after a
  compromise can exhaust a bundle. Compaction (above) is the remedy. *Note
  (`warded/0.8`, M6): discharged by ADR-0013. A run needs only the
  rotations that seal the statements it judges, in the bundle or in a
  supplied log.*

## Scenarios (informative)

Alice is a `did:warded`. Her op key K1 lives in her gateway; her
inception commits to three rotation keys with threshold 2: R1 (paper, in
a safe), R2 (a hardware token) and R3 (held by her sister). Bob is a
`did:key`.

- **S1, normal rotation.** For a new laptop, R1 and R2 sign rotation 1,
  naming K2 (which also signs) and fresh commitments to new rotation
  keys. Alice and her sister then destroy R1, R2 and R3: kept, any two of
  them could fork the identity from its inception for ever (RFC-0002 §10,
  Retired rotation keys). Her earlier consent signed with K1 stays VALID,
  with `key_basis` (Alice, K1, superseded), and `identities` shows
  sequence 1. If K1 may survive in a backup, her wallet should rotate hard
  instead: `compromised: [K1]` and seals of everything K1 signed that must
  keep counting, taken from the signing log; her old consents then count
  as sealed, and nothing K1 signs later counts.
- **S2, lost keys.** (a) K1 lost: if it is known to be destroyed (a wiped
  token), a soft rotation as in S1; if it was lost with a laptop or a
  backup, a hard rotation declaring it, with seals. (b) R1 lost: R2 and R3
  rotate at once to a set without R1, then are destroyed; otherwise
  whoever finds R1 needs only one more key of that state to fork it. (c)
  R1 and R2 lost: the identity is frozen. K1 still signs, but its
  compromise can never be declared, its delegations stay live, results
  that rely on it still say `"unchecked"`, and agreements that name Alice
  cannot move to another identity (RFC-0004 A7.4). Alice creates a new
  identity while K1 works, moves to it, then revokes the frozen
  identity's delegations. (d) Everything lost: the identity is dead; past
  signatures keep their judgement.
- **S3, stolen key used to backdate.** Mallory copies K1 while it is
  current and signs a consent with an old `signed_at`; it counts until
  Alice reacts. Alice's next rotation, signed by two of her rotation keys,
  names a new op key K3, declares `compromised: [K1]`, and seals every
  genuine statement K1 signed that her signing log, mirrored off the
  gateway, confirms (Mallory may have written to the copy on the gateway).
  Any verifier given that rotation judges Mallory's consent
  `E_KEY_COMPROMISED` and Alice's sealed ones VALID; a forgotten genuine
  consent is re-signed with K3 on request, after Alice checks it. Mallory
  can neither rotate, declare, seal, terminate nor fork, since K1 was never
  one of Alice's rotation keys, and K9 rejects any chain in which an op
  key is also a rotation key of an earlier state or signs a later
  rotation as one (RFC-0002 §5.7; confirmations 7 and 11). Mallory keeps
  K1: before the declaration, a status she signs with it revokes every
  delegation of Alice whose identifier she learns; after it, only the
  delegations that K1 signed (confirmation 10), so Alice re-signs with K3,
  instead of sealing, the genuine K1 delegations she wants out of
  Mallory's reach. The genuine K1 statuses that revoke delegations signed
  by other keys keep doing so because her rotation seals them; one she
  forgot stops revoking those delegations until she re-signs it with K3.
  Limit: Alice could disown a genuine consent the same way, visibly.
- **S4, withheld rotation.** Mallory gives Carol a bundle holding her
  consent and Alice's key events without the declaring rotation: VALID,
  with Alice's older tip in `identities`. Carol obtains Alice's log
  elsewhere, VerifyKeyEvents shows a later tip, and with the declaring
  rotation added the result is INDETERMINATE (`E_KEY_COMPROMISED`).
  Keeping the declaration but dropping an earlier rotation gives
  `E_KEL_MISSING`; a forged rotation gives INVALID (`E_KEL_AUTHORITY`); a
  dangling junk rotation naming Alice gives INDETERMINATE. If Alice's key
  events designate witnesses (`warded/0.8`, ADR-0012) and she delivered the
  declaration to them, Mallory's bundle goes stale within `max_age`, and a
  single newer checkpoint that Carol obtains shows at once that an event is
  missing (`E_KEY_STATE_CONFLICT`).
- **S5, stolen rotation keys.** Mallory obtains two of the rotation keys
  Alice's current state committed to and signs her own rotation naming
  her key: she now controls the identity. If Alice also rotates from the
  same state, a bundle holding both rotations shows a fork: signatures by
  either new op key are `E_KEL_DUPLICITY`, keys introduced before the
  fork are judged normally, and the declarations of both branches apply.
  No rule picks a winner; Alice starts a new identity. The same holds for
  two rotation keys of any earlier state that Alice did not destroy:
  Mallory forks from that state, voids every later seal, and declares any
  earlier op key compromised (RFC-0002 §10, Retired rotation keys).
  Terminating the identity does not stop this, nor does it stop a
  surviving op key: a terminal rotation should declare every op key that
  may survive, and its parent's rotation keys must still be destroyed
  (RFC-0002 §9.6).

## Consequences

- `warded/0.6` supersedes `warded/0.5` without compatibility, for every
  object that carries `spec`. For inputs whose actors are all `did:key`,
  every verdict and code is unchanged apart from `spec`, `key_revocation`
  stays `"unsupported"`, and results gain `identities: []` and
  `key_basis: []` (`null` when INVALID or halted).
- New codes: `E_DUPLICATE_KEY_EVENT`, `E_KEL`, `E_KEL_AUTHORITY`
  (INVALID); `E_UNSUPPORTED_KEY_EVENT`, `E_KEL_MISSING`, `E_KEY_UNKNOWN`,
  `E_KEY_COMPROMISED`, `E_KEL_DUPLICITY`, `E_PARTY_KEY` (INDETERMINATE).
  New tags: `warded/v1/key-event-id`,
  `warded/v1/next-key`, `warded/v1/statement-seal` (hash) and
  `warded/v1/key-event` (signature).
- Every `agreement/` and `negotiation/` vector is re-minted; vectors that
  used `warded/0.6` as the unsupported next `spec` use `warded/0.7`; new
  depth vectors cover bundles with key events (depth 6, and 8 embedded);
  a new `keys/` category covers VerifyKeyEvents; the M2b coverage is
  listed in `testvectors/README.md`.
- Implementation (next step): `did:warded` syntax and an actor parser in
  `protocol/identity`; a new standard-library-only `protocol/keylog`
  package (builders, `event_id`, `nextdigest`, `seal`, K1–K9, derived
  state, KeyState, InChain, VerifyKeyEvents); wiring in the RFC-0004 and
  RFC-0005 verifiers; the command `warded-verify keys`, with a merge
  helper (`warded-verify keys merge`, assembler tooling of the Go command
  only, not a verification entry point) that merges key events by
  `event_id`, keeps a copy that passes K1–K7 and K9 clause 2, and, for a
  negotiation bundle, merges the resulting outer key events, those of the
  first input included, into each embedded bundle that judges their
  identity, so that a merged declaration reaches every candidate
  (RFC-0002 §5.9); optionally a non-normative `detail` naming the failing step and
  element; the vector generator; and a clean-room TypeScript module
  written from the specification and the vectors only, whose README and
  unit tests are brought to `warded/0.6` at the same time. No new
  cryptographic primitive is needed.
- Gateway guidance (warded-mcp threat model): keep a durable, append-only
  signing log per key, recording at signing time each statement's tag,
  seal and key, mirrored off the signing host, and after a theft seal only
  what a copy kept off the host confirms; retire any key that may survive
  in a backup (for example a synchronized or backed-up keychain) by a hard
  rotation with seals, declaring and sealing in the same rotation; seal in
  that rotation, or re-sign, the negotiation `join` events of a key it
  declares, and its genuine revocation statuses that revoke delegations
  signed by other keys (confirmation 10); seal only what must keep
  counting, rotate op keys often so that a compromise disowns few
  statements and a recovery needs few seals (RFC-0002 §10, Seal capacity),
  and sign through short-lived RFC-0003 delegations where possible;
  destroy every rotation key of a state once a rotation from it is
  published; keep rotation keys offline and never use them as op keys; run
  day-to-day devices through RFC-0003 delegations rather than extra op
  keys, and, until delegated negotiation events (M3.1), retire an op key
  copied to several devices for negotiation only by a hard rotation with
  seals; publish key event logs and push rotations to counterparties
  (RFC-0002 §10, §11).
- Repudiation and withholding are explicit limits of `warded/0.6`
  (explicit statements above); both are addressed by later work (time
  evidence, M2b.1).
