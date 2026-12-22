# ADR-0012 — Witness checkpoints for identity key state (M2b.1)

- Status: Accepted (2026-12-10, maintainer decisions M6-4 and M6-5, and
  the part of M6-9 on key freshness, below; specified in RFC-0002,
  RFC-0003, RFC-0004, RFC-0005, RFC-0006 and RFC-0007, `warded/0.8`).
- License of this document: CC-BY-4.0
- Protocol version: `warded/0.8`, which supersedes `warded/0.7`. The same
  bump carries agreement continuity (ADR-0011) and compaction of key event
  logs (ADR-0013) (decision M6-1, recorded in ADR-0011).
- Discharges: decision D4 of ADR-0009 (option B, "planned as M2b.1"), its
  deferred row "Witness checkpoints with `max_age`", and, for witnessed
  identities, its debt "Withholding of key events", narrowed to the
  residual risks R1–R8 below. The value `"fresh"` of `key_revocation`,
  reserved since `warded/0.6`, is now produced.
- Handoff §18 question addressed: 12 (offline verification and revocation
  freshness) is answered for the key state of witnessed identities, except
  for the log before an adoption (R4) and the outer record of a
  negotiation.
- Related: ADR-0005 (freshness of delegation revocation, the rule copied
  here), ADR-0007 (decision D3, one `spec` value per verifier; RFC-0005
  records that do not depend on time), ADR-0009 (decisions D4 and D5,
  confirmations 8, 9 and 12), ADR-0010 (resource requests), ADR-0011
  (decisions M6-1 and M6-2), RFC-0002 §5.10, §5.11, §6.5, §7.6 and §9.3

## Context

Whoever assembles a bundle can leave out a later key event of a
`did:warded` identity: a rotation, a compromise declaration or a terminal
rotation. Every verifier then judges the withheld state as current, for
ever (RFC-0002 §9.3; ADR-0009, scenario S4). A withheld delegation
revocation, by contrast, stops helping after `max_age`, because a
`check=status` link counts only with a recent positive status (RFC-0003
§9). ADR-0009 (decision D4) chose to report the presented tips and to say
`"unchecked"`, and planned the missing bound as M2b.1: "an identity names
witnesses and a `max_age`, and its signatures then need a fresh
witness-signed checkpoint of the presented tip, a copy of the RFC-0003 §9
freshness rule". It noted the cost: one object, one step that reads `at`,
and witness operations nobody runs yet.

Acceptance criteria: an identity names its witnesses and a maximum age in
an establishment event, and can adopt them at its next rotation (AC1); one
new signed object, a checkpoint of a key event log head (AC2); a grant of a
witnessed identity counts only with fresh checkpoints of the presented key
state, by the rule of RFC-0003 §9: inclusive bounds, declared time not
later than `at`, signed `secs()` arithmetic (AC3); whatever reads `at` only
notes INDETERMINATE, and INVALID and `E_REVOKED` depend only on the bytes
(AC4); the result says that it is fresh, and on what time this rests
(NEG-010) (AC5); verifiers of `warded/0.6` and `warded/0.7` never call the
new key events INVALID, and the type `"warded.key-event"` stays frozen
(AC6); verification is offline, from the bundle bytes and `at` (AC7);
implementable from the text alone by both verifiers, with hand-written
vectors (AC8); nothing unrecorded: no time evidence, no compaction, no
fork resolution, no transport, no new verifier input (AC9).

## Prior art

| System | Taken | Left |
|---|---|---|
| KERI (witness lists and thresholds in establishment events, receipts, first-seen policy) | Designation in establishment events by the rotation authority; a threshold; duplicity as evidence | Receipts that gate events (witnesses on the critical path of a rotation, and chains that older verifiers reject); agreement among witnesses, watchers; attesting the first branch seen of a fork |
| `did:webvh` (witnesses named by `did:key` in a log parameter) | `did:key` witnesses named by the controller in its own log | Approval of log entries as a precondition; weights; hosting; no maximum age, so no bound on withholding |
| C2SP `tlog-witness` and `tlog-cosignature`, Certificate Transparency | The meaning of a checkpoint ("as of this time, nothing later than this head"); a time inside the signed bytes; a witness that never goes back, and persists before it signs | Merkle trees and consistency proofs (a key event log is shipped whole, and an `event_id` commits to its history); a list of witnesses configured in each client; gossip |
| TUF (timestamp role) | The freeze-attack model: a short, positive, expiring statement by a signer that the authority designates | State remembered by the client; an expiry chosen by the signer (here the maximum age belongs to the identity's configuration) |
| OCSP stapling | Freshness evidence carried with the statement, as revocation statuses already are | Responder infrastructure |

## Decision

1. **Designation.** A new key event type, `"warded.key-event.witnessed"`,
   is a key event with one more required member, `witnesses`: `threshold`,
   1–8 `did:key` in `keys`, and `max_age` from 60 seconds to one year. It
   may be an inception, a rotation or a terminal rotation, and states its
   configuration in full. A witnessed event adopts or changes the
   configuration, a rotation of type `"warded.key-event"` drops it, and
   the configuration of the presented tip is in effect: `Witnesses(X)`
   (RFC-0002 §5.10, §6.4).
2. **Role separation.** A witness key is never the op key of the event
   that designates it or of one of its ancestors, nor a rotation key that
   the event commits to (K7, K9 clause 4, `E_KEL`).
3. **Checkpoint.** A witness signs `{type, identity, sequence, head,
   witness, issued_at}`: as of `issued_at`, the latest key event of
   `identity` that it had accepted is `head`, at `sequence`. The object
   has no `spec`, its own identifier `checkpoint_id` and two new tags
   (RFC-0002 §5.11, RFC-0006 §5 and §6.2). Rules WO-1 to WO-9 are
   normative for witnesses.
4. **Carriage.** `witness_checkpoints`, 0–256 envelopes, is a new optional
   member of an RFC-0004 bundle and of an RFC-0007 request bundle. An
   RFC-0005 bundle has none; its embedded bundles carry their own.
5. **Checks.** Steps CP1–CP7, after K1–K9, validate every checkpoint in
   the layout of the status steps S1–S7. They never read `at` or the key
   state (RFC-0002 §6.5, RFC-0004 §8.4a).
6. **Freshness.** `KeyFresh(X, at)` is unwitnessed, fresh(t), stale or
   conflict (RFC-0002 §7.6). A designated witness counts with its newest
   checkpoint within the maximum age whose `head` is a presented event of
   `X` at that `sequence`; `threshold` of them make `X` fresh. A checkpoint
   by a designated witness, dated at or before `at`, that names an event
   the bundle lacks makes `X` conflict, however old it is. *Note (M6): an
   event that the verifier supplies, or summarizes in a key snapshot, is
   not lacking (ADR-0013, RFC-0002 §7.6).*
7. **Grants only.** A self-signed consent (new RFC-0004 step C9b) and a
   chain rooted in the identity (new RFC-0003 step C15.2, applied to
   requests by RFC-0007 QT.2) count only when the identity is unwitnessed
   or fresh. Otherwise the run notes `E_KEY_STATE_STALE` or
   `E_KEY_STATE_CONFLICT`, both INDETERMINATE. KeyState, InChain, the
   polarity of RFC-0002 §7.4, `RevokedSet` and every INVALID path are
   unchanged, and so is the outer record of a negotiation.
8. **Reporting.** `key_revocation` is `"fresh"` when the result relies on
   at least one actor and every one is a witnessed `did:warded`. A new
   result member, `key_freshness`, gives `{identity, freshness,
   witnessed_at}` for each witnessed identity of `identities`. The
   identity report keeps its six keys.
9. **The bound.** If a key event reached `n − t + 1` of the `n` witnesses,
   with threshold `t`, of the state that a bundle presents in its place,
   and the witnesses follow their rules, withholding it stops helping
   `max_age` seconds later. RFC-0002 §9.3 states the bound in full, with
   its argument and what it does not cover.

New codes: `E_DUPLICATE_CHECKPOINT` (INVALID), `E_KEY_STATE_STALE` and
`E_KEY_STATE_CONFLICT` (INDETERMINATE). No new verifier input.

## Maintainer decisions (2026-12-10)

The maintainer took every recommendation of the M6 integration plan.
Decisions M6-1 to M6-3 are recorded in ADR-0011, and M6-6 to M6-8, on
compaction, in ADR-0013. Decision M6-9 covers two result members: the one
for key freshness is recorded here, the one for key snapshots in ADR-0013.

### M6-2, applied to key events: freeze outcomes, not text

ADR-0011 records the decision, and leaves its text for key events to this
ADR. ADR-0009 (decision D5) and RFC-0002 §5.8 said that another key event
format needs a new `type` **and new tags**, and that the steps for the
frozen type never change. RFC-0002 §5.8 now says:

- what is frozen for `"warded.key-event"` is the outcome of K1–K9 for every
  list of such events, not the wording of the steps;
- a later version may give a meaning to a reserved type
  `warded.key-event.*`, which earlier verifiers note and never reject;
- a new format reuses an existing tag where it uses the same construction,
  because `type` is inside every hashed and signed payload, and defines a
  new tag only where a construction changes.

The witnessed type therefore reuses the four key event tags, and the
`did:warded` of a witnessed inception is derived like any other. Rejected:
new tags for the witnessed type (two derivations of a `did:warded` in every
verifier, more vectors, no security gain).

### M6-4: Witness designation and effect

Chosen: option A. The identity names its witnesses in its key events, and
its grants count only when fresh.

| Option | Trade-off | Outcome |
|---|---|---|
| **A. The identity's rotation authority designates them, in key events of a new type, and grants are gated** | The designation travels with the log and only rotation keys change it; verification stays offline and needs no new input; VALID itself implies freshness, so a consumer that reads only `verdict` is protected. Costs: availability depends on the witnesses; keys used before an adoption can still be presented as `"unchecked"`; `warded/0.7` verifiers see such logs as INDETERMINATE. | Chosen |
| B. A verifier input lists the witnesses of each identity | No change to key events, and the relying party picks whom it trusts. But results depend on a third input, and every relying party must learn each identity's witnesses out of band. | Rejected |
| C. Report only: `"fresh"` or `"unchecked"`, with unchanged verdicts | No availability risk. But a consumer that reads only `verdict` gets no bound, so the requirement that ADR-0009 recorded is not met. | Rejected |
| D. A, plus a verifier input that requires given identities to be witnessed | Closes the adoption downgrade (R4) for an informed relying party. A third input that nobody recorded; it can be added later without changing A. | Deferred |

Sub-variants considered within A:

| Question | Chosen | Rejected |
|---|---|---|
| Who may adopt, change or drop a configuration | Any establishment event: a witnessed one states it in full, one of type `"warded.key-event"` drops it, and the presented tip governs. Only rotation keys sign rotations, so a thief of an op key cannot opt out. | A ratchet that makes a rotation of type `"warded.key-event"` INVALID after a witnessed parent: it changes the outcome of a frozen format, traps a holder whose witnesses disappear, and gains nothing against a thief who holds the rotation keys. Adoption at inception only: contradicts ADR-0009 D4, and existing identities would have to start again. A designation sealed in a rotation: a seal is opaque, so a presenter could keep the rotation and hide the designation. |
| What is gated | Grants, where `at` is already read: self-signed consents and the root of every delegation chain, whatever its links' `revocation.check` | Revocations: `E_REVOKED` would depend on `at`, and a restriction would weaken as time passes (RFC-0002 §7.4). The outer record of a negotiation, by a new step or by a report: it would make the record depend on `at` (RFC-0005 §9.1), and acceptance already flows through gated consents. |
| Role separation | Witness keys differ from the op keys of the event and of its ancestors, and are not among the rotation keys that the event commits to: at most 8 more `nextdigest` computations per witnessed event (37 239 per bundle, from 35 191) | Op keys only: a stolen witness key could also be a rotation key of the state it vouches for. All the ancestors' commitments too: about 260 000 more computations per bundle. |

### M6-5: Checkpoint format and evaluation

Chosen: option A, a version-free checkpoint of six members, with a conflict
rule.

| Option | Trade-off | Outcome |
|---|---|---|
| **A. A six-member checkpoint without `spec`; a checkpoint by a designated witness that names an event the bundle lacks is a conflict** | Witnesses need not know protocol versions, and one checkpoint serves every version that keeps the format. Whoever holds one newer checkpoint detects a withheld event at once, whatever its age. Costs: one more code, and one dishonest designated witness can deny freshness, which only affects availability and ends when it is rotated out. The format is frozen once released. | Chosen |
| B. A pure copy of the RFC-0003 §9 rule: checkpoints that match no presented event are ignored | The smallest. But a newer checkpoint that reveals a withheld rotation would be ignored while older ones, still within the maximum age, count. | Rejected |
| C. A, with an optional member that names a summary of the log | One format for a later feature in which witnesses anchor compaction. A frozen member for a feature nobody recorded, and anchoring by the witnesses that the log itself designates is circular. | Rejected |
| D. Checkpoints that carry `spec` | Uniform with statements. But every bump would void outstanding checkpoints, and witnesses would sign once per version. | Rejected |

Sub-variants considered within A:

| Question | Chosen | Rejected |
|---|---|---|
| What a checkpoint is matched against | Every presented event of the identity, `E(X)`, on every branch: a bundle that holds `head` holds everything the witness had accepted, and adding an authentic event never costs freshness | The events before a presented fork only: a checkpoint of a presented branch would make the keys introduced before the fork INDETERMINATE, which ADR-0009 (scenario S5) judges normally |
| Several checkpoints by one witness | The newest within the maximum age counts, and any conflicting one makes the identity conflict | Selecting the latest per witness, with rules for ties and for equivocation: more rules and codes for the same fail-safe effect |
| Duplicates | INVALID `E_DUPLICATE_CHECKPOINT`, like a duplicate status or key event | Counting a duplicate once, which departs from every other list of a bundle |

### M6-9 (part): Reporting — a new member `key_freshness`

Chosen: option A. The member for key snapshots is recorded in ADR-0013.

| Option | Trade-off | Outcome |
|---|---|---|
| **A. A new member of the RFC-0004 and RFC-0007 results, and so of the candidate results of RFC-0005: one entry per witnessed identity of `identities`, `null` exactly when `identities` is `null`** | The six-key identity report, the output of VerifyKeyEvents and the version-free `keys/` vectors do not change. `witnessed_at` plays the role of `status_times`: a relying party can apply a stricter age without verifying again. Cost: one more key in every result. | Chosen |
| B. Extend the identity report | One place. But it changes the output of VerifyKeyEvents, which takes no `at`, and every `keys/` vector. | Rejected |
| C. Only `key_revocation` and the codes | The smallest. But the time on which freshness rests would be invisible (NEG-010). | Rejected |
| D. A, plus the labels of lineage elements | Concerns ADR-0011: labels are declarations, and could be misread as verified. | Rejected |

## Designer choices (not maintainer decisions)

Taken as the design recommended; each can be revisited only under a new
`spec` value or, for the two version-free formats, under a new `type`.

- **Names.** The type is `"warded.key-event.witnessed"`, not `.witness`,
  which existing vectors use as the example of a reserved type; every
  other value of the family stays reserved.
- **`witnesses` is required and restated in full** in every event of the
  type; nothing is inherited. Rejected: a configuration that carries
  forward until changed, which a reader of one event could not see.
- **Terminal rotations may be witnessed**, so that the statements of a
  terminated identity can stay gated.
- **Witnesses are `did:key` only**, 1 to 8 per configuration. A
  `did:warded` witness would need its own log in every bundle.
- **`witness` is a member of the payload**, and must equal the signing key
  (CP4, `E_SIGNER_MISMATCH`), so that every checkpoint describes itself and
  two witnesses never share a `checkpoint_id`.
- **CP5 notes at once**, as RFC-0004 S5 does, and not at the end as K4
  does: checkpoints never appear in the outer negotiation bundle, whose
  merge property is the reason for the pending notes of K1 and K4. A
  checkpoint with an unsupported `alg` is noted, never ignored: it may be
  the evidence of a withheld event.
- **Conflict comes before fresh** in KeyFresh, and has no lower time
  bound.
- **Order of C15**: the window, then the key state of the root, then the
  statuses, one note at most.
- **`key_freshness` lists every witnessed identity of `identities`**, so
  it does not depend on which step needed it.
- **Limits**: 0–256 checkpoints per bundle, one from each of 8 witnesses
  for 32 identities, as many as `key_events`; `max_age` in the range of
  RFC-0003 §4.1.
- **No standalone entry point for checkpoints.** A checkpoint means
  nothing without a log and an `at`; VerifyKeyEvents takes neither
  checkpoints nor `at`, and does not change.
- **Reference tooling.** The Go module offers builders for checkpoints,
  and `warded-verify keys merge` also merges the checkpoints of a bundle.
  `warded-witness` (`init`, `sign`, `show`) is a minimal witness that
  follows WO-1 to WO-6 on files, without a network or a daemon; it is not
  a verification entry point, and a clean-room verifier needs no
  counterpart.

## Alternatives rejected

| Alternative | Why |
|---|---|
| Mandatory witnesses for every identity | Mandatory infrastructure, which fails when the witnesses are down (ADR-0009 D4) |
| Witness receipts as a condition for a key event (KERI, `did:webvh`) | Witnesses on the critical path of a recovery; older verifiers would reject such chains |
| Checkpoints as seals, or as time evidence for statements | The deferred evidence work; a witness could then resurrect statements of a compromised key |
| Checkpoints as elements of `key_events` | Mixes signers and shares the budget of 256 events |
| A reserved family of checkpoint types | Unneeded: checkpoints travel only in containers that carry `spec`, so another format arrives with a bump, on which older verifiers halt; it would also add a second kind of element that is noted instead of failed (RFC-0004 §3) |
| Merkle or consistency proofs | A key event log is shipped whole, and each `event_id` commits to its history |
| State remembered by verifiers | Verifiers are stateless: a result is a function of the bytes and `at` |
| No bump, as additive text under `warded/0.7` | Closed schemas and changed counting rules would make two `warded/0.7` verifiers disagree on the same bytes |

## Residual risks

Stated in RFC-0002 §9.3 and §10:

- **R1, detection delay.** Between the theft of an op key and its
  declaration, the thief signs statements that count and that are fresh.
- **R2, trust in the witnesses.** `"fresh"` is worth the honesty, and the
  clocks, of `threshold` witnesses that the identity chose, not the
  relying party.
- **R3, retired witnesses.** A presenter who withholds a reconfiguration
  reverts to the former witnesses; if `threshold` of them are hostile, or
  their keys stolen, they vouch for the former head. HO-3, WO-2 and WO-8
  limit it.
- **R4, downgrade before an adoption.** The log of an identity can be
  presented without the rotation that adopted witnesses: a key used before
  it still counts, as `"unchecked"`, never as `"fresh"`. A log
  whose every event designates witnesses from its inception on leaves no
  such prefix; otherwise the relying party requires `key_revocation:
  "fresh"`. A fork from a state without witnesses, signed by m rotation keys
  of that state, has the same effect on a verifier that holds the adopting
  rotation (clarification 9). The maintainer decided to keep it as a
  documented limit of `warded/0.8` (2026-12-22).
- **R5, theft of rotation keys.** Whoever holds m rotation keys controls the
  identity and its witnesses. No rule picks the winner of a fork; honest
  witnesses stop signing, so the identity goes stale, unless the fork is
  from a state without witnesses (R4).
- **R6, availability.** Witnesses unreachable for longer than `max_age`
  make every grant of the identity INDETERMINATE at a current `at`.
  Archival verification uses the bundle as it was verified, with its
  checkpoints.
- **R7, local equivocation.** Without gossip, a witness can show different
  heads to different relying parties.
- **R8, undelivered events.** A witness that was never given an event
  honestly keeps vouching for the state before it. Delivery is the duty of
  the holder (HO-3).

A witness learns the whole key event log of each identity it follows, and
identities that share a witness are linked by its key (RFC-0002 §10).

## Explicit statements

Guaranteed by `warded/0.8`:

- The outcome of K1–K9 for a list of key events of type
  `"warded.key-event"` is the one of `warded/0.6` and `warded/0.7`.
- INVALID and the INVALID code never depend on `at`. A checkpoint makes a
  bundle INVALID only by its own defect (CP1–CP4, CP6, CP7), never by what
  it says, and `RevokedSet`, hence `E_REVOKED`, never depends on
  checkpoints.
- For a bundle without a witnessed key event, every verdict and code is
  unchanged; results gain `key_freshness`, `[]` or `null`.
- A result with `key_revocation: "fresh"` relies only on identities whose
  witnesses vouched, within their maximum age, for key events that the run
  has: from the bundle or, since ADR-0013, from the key history that the
  verifier supplies.
- `warded/0.6` and `warded/0.7` verifiers note witnessed key events
  (`E_UNSUPPORTED_KEY_EVENT`), never reject them.

Not guaranteed:

- that no key was stolen: witnesses bound the withholding of what they
  accepted, and detect no theft;
- that the witnesses are honest, or that they were given every key event;
- when any statement was signed: repudiation and backdating remain the
  subject of time evidence (EPIC 5);
- that a witnessed identity stays usable: a grant needs new checkpoints at
  every later `at`;
- anything about the events of a negotiation's outer record, whose
  `key_revocation` is never `"fresh"`.

## Editorial choices recorded

- RFC-0002: §5.10, §5.11, §6.5 and §7.6 are new; §6 now covers CP1–CP7.
  RFC-0004 §8.4a and step C9b are new, numbered so that no existing step
  changes its number. RFC-0003 step C15 gains sub-step 2: the freshness of
  statuses, formerly C15.2, is C15.3, and the counted outcome C15.4. Three
  descriptions of M2 vectors that cited the former number are updated;
  their bundles and expected results are unchanged.
- The version histories have one entry per document for `warded/0.8`,
  shared with ADR-0011.
- "Checkpoint" alone never names a summary of a key event log. The rows of
  RFC-0005 §18 and of ADR-0009 that said "compaction or checkpoints" mean
  compaction.
- ADR-0009 and ADR-0010 carry dated notes pointing here.

## Clarifications made while specifying

None changes a decision above. Clarification 8 was made when the Go
reference verifier and the clean-room TypeScript verifier, written
independently from the text, were compared, and clarification 9 when the
whole of `warded/0.8` was reviewed.

1. **WO-1 and the limit of 256 events.** A witness accepts an event only if
   the identity's log, from its inception, passes VerifyKeyEvents, which
   takes at most 256 events. RFC-0002 §5.11 says so, and that compaction of
   key event logs extends the rule: the entry point it needs does not exist
   without compaction. *Note (M6): it is SnapshotKeyEvents (ADR-0013,
   RFC-0002 §8.2).*
2. **CP3 and unusable elements.** A checkpoint is compared with every
   earlier element, including those that CP5 marked unusable:
   `checkpoint_id` covers the payload, not the signature or its `alg`.
3. **`key_freshness` reads `at` outside the steps that note.** RFC-0004
   §8.1, RFC-0005 §9.1 and RFC-0007 §8.1 say so: the member depends on `at`
   and changes no verdict.
4. **VerifyChain takes the usable checkpoints** as an explicit input
   (RFC-0003 §10.1), since only C15.2 reads them.
5. **Notes with the same code.** An unsupported `alg` gives
   `E_UNSUPPORTED_ALG` at K4 and at CP5, so a vector cannot show which came
   first. The vectors of the note order use the note of K1.
6. **A server's own store.** RFC-0007 §11.1 lets a server obtain key events
   and checkpoints itself (RFC-0002 §9.3), and says which checkpoints it
   includes: the newest of each designated witness not later than `at`, and
   those whose `head` it lacks.
7. **KeyState comes first.** A gap, an unknown key or a declared compromise
   is noted (KS1 to KS5) before freshness is examined, so a run never notes
   two codes for one statement. `key_freshness` still has an entry for the
   identity: it can be fresh, by checkpoints of an event before the gap,
   while its statements are noted `E_KEL_MISSING`.
8. **Reach of role separation.** K7 and K9 clause 4 compare a witness key
   with the op keys of the designating event and of its ancestors, and
   with the rotation keys that this event commits to, as decision M6-4
   chose. RFC-0002 §10 said "the commitments of the chain" instead, and
   WO-8, which binds witnesses, forbids every rotation key. §5.10 now
   says that verifiers compare nothing else, so a rotation key that the
   event reveals, or that only an ancestor committed to, is accepted, and
   §10 says that it is not detected. The two verifiers already agreed;
   `keys/153-witnessed-k9-parent-rotation-keys` pins it.
9. **A fork from a state without witnesses.** Under a fork, `Witnesses(X)`
   is that of the last event before it (RFC-0002 §6.4). If that event
   designates none, for example because the fork is from a plain inception,
   the identity is unwitnessed (KF1): a key introduced before the fork
   counts as `"unchecked"` and nothing goes stale, even in a run that has a
   later rotation that adopts witnesses, from the bundle or from the key
   history of the verifier. Only m rotation keys of that state can sign such
   a fork. Under a fork from a witnessed state, the witnesses of that state
   apply, even if a later rotation dropped witnesses and another adopted
   them again. The text said without this exception that a forked identity
   goes stale (RFC-0002 §5.11, §7.6; R5) and that a verifier which supplies
   what it holds cannot be taken back (RFC-0002 §9.3; ADR-0013,
   clarification 24). It now states the exception, and HO-2 tells holders to
   destroy the rotation keys of every state before the adoption. No outcome
   changes: judging the keys introduced before a fork normally is scenario
   S5 of ADR-0009. The maintainer decided on 2026-12-22 that this stays a
   documented limit of `warded/0.8`: they are not gated under such a fork,
   and no rule changes. `agreement/754-witness-adoption-forked` and
   `request/270-witness-owner-adoption-forked` pin it with the adoption in
   the bundle, `agreement/755-kel-history-log-adoption-forked` and
   `agreement/756-kel-history-snapshot-adoption-forked` with the adoption in
   the key history of the verifier;
   `agreement/757-kel-history-log-adoption-forked-declared` shows that a
   declaration which the verifier holds still applies.

## Deferred items

| Item | Milestone or condition |
|---|---|
| A verifier input that requires given identities to be witnessed (option D of M6-4) | Later; it changes no format |
| Gossip among witnesses, and transport of key events and checkpoints | Transport; not in the protocol |
| `did:warded` witnesses | Later, with its own ADR |
| Compaction anchored on checkpoints | Not planned: anchoring by the witnesses that the log designates is circular; a new object under its own ADR would be needed (ADR-0013) |
| Third-party time evidence for statements, including witness-attested time | Evidence work (EPIC 5) |
| Owners and counterparties with witnesses in warded-mcp: storing and importing checkpoints, restating `witnesses` at each rotation, warnings before a key state goes stale | warded-mcp, after its move to `warded/0.8` |

## Debt recorded

- **Operations.** The bound exists only where somebody runs witnesses and
  holders deliver their key events. The protocol cannot check either.
- **Lifetime.** A witness can follow an identity only while its whole
  history fits in one log, and checkpoints do not shorten logs. Compaction
  of key event logs stays required before 1.0 (ADR-0009). *Note (M6): done
  by ADR-0013. A witness checks new events against its own key snapshot,
  and can follow an identity for up to 1024 key events.*

## Consequences

- RFC-0002: §1, §3.3, §5.4, §5.8, §5.9, new §5.10 and §5.11, §6 (K1, K2,
  K7, K9 clause 4, `Witnesses(X)`, the bound of 37 239 computations, new
  §6.5), §7.4, §7.5, new §7.6, §8, §9.1 to §9.4, §10, §11 and §12.
- RFC-0003: §8, §9, §10.1 to §10.4 (step C15.2), §11.1, §11.3, §11.4, §12,
  §14 and §15.
- RFC-0004: §1 to §3, §4.1.1 (S4, wording), §7, §8.1, B2, new §8.4a, C9a,
  new C9b, C15, §8.8, §9.1 to §9.3, §10.2, §11 to §13 and §14.1.
- RFC-0005: §1, §7.1 to §7.3, §9.1, B2 (wording), §9.8, §10.2, §11.2,
  §11.3, §15 to §20 and §21.1. The outer algorithm does not change.
- RFC-0006: §4.2, one hash tag and one signature tag (§5, §6.2) and the
  paragraph on formats without `spec` (§5).
- RFC-0007: §1 to §3, §5.1 to §5.3, §8.1, QB2, §8.5, §8.7, QT.2, §9.1,
  §9.2, §10, §11.1, §11.2, §11.5, §12 to §16.
- Both verifiers implement the witnessed type, CP1–CP7, KeyFresh, C9b,
  C15.2 and the new result member. The vectors are re-minted once for
  `warded/0.8`, with ADR-0011; this change keeps the bytes, the verdict and
  the code of every one of them, and adds `key_freshness` to the expected
  results of `agreement/`, `negotiation/` and `request/`. The outputs of
  the existing `keys/` vectors do not change. New vectors cover the
  witnessed type, the checkpoint steps, the freshness rules and their
  boundaries (`testvectors/README.md`, "Required coverage for M6
  witnesses").
- Holders who adopt witnesses should wait until their relying parties run
  `warded/0.8`: earlier verifiers cannot resolve a log that holds a
  witnessed event.
- Revisiting the decisions above requires a new `spec` value. Changing the
  witnessed key event or the checkpoint requires a new `type`.
