# ADR-0013 — Key snapshots and supplied key history (M6)

- Status: Accepted (2026-12-10, maintainer decisions M6-6, M6-7 and M6-8,
  and the part of M6-9 on key snapshots, below; specified in RFC-0002,
  RFC-0003, RFC-0004, RFC-0005, RFC-0006 and RFC-0007, `warded/0.8`).
- License of this document: CC-BY-4.0
- Protocol version: `warded/0.8`, which supersedes `warded/0.7`. The same
  bump carries agreement continuity (ADR-0011) and witness checkpoints
  (ADR-0012) (decision M6-1, recorded in ADR-0011).
- Discharges: the deferred item "Compaction or checkpoints of key event
  logs, and logs shared by reference across bundles" of ADR-0009, required
  before 1.0, and with it the debts "Lifetime of key event logs" and "Seal
  capacity" of ADR-0009, the row "Compaction of key event logs" of ADR-0010
  and the debt "Lifetime" of ADR-0012, down to the residual limits below.
- Related: ADR-0007 (decision D3, one `spec` value per verifier), ADR-0009
  (decisions D1, D3 and D5, confirmations 9 to 12), ADR-0010 (request
  bundles assembled by the server), ADR-0011 (decisions M6-1 and M6-2),
  ADR-0012 (freshness, and why designated witnesses do not anchor),
  RFC-0002 §5.12, §6.6, §8.1, §8.2 and §9.7

## Context

A `did:warded` identity is judged from its key events. Up to `warded/0.7`
they had to be in the bundle, all of them, from the inception (RFC-0002
§7.1, KS1 and KS2). A bundle holds at most 256 key events, for all the
identities it judges together, within its 1 MiB. Seals compete for the same
space: about 13 000 in a whole bundle. Each embedded bundle of a
negotiation, and the agreement bundle embedded in a request, needs its own
copy, and a relying party that holds a newer key event has to edit each of
these bundles to apply it (RFC-0002 §5.9).

An identity that rotates every week therefore outgrows a bundle within five
years, and one that seals much history after a compromise much earlier.
From then on it cannot be judged at all, although nothing is wrong with it.
ADR-0009 recorded this as debt, "required before 1.0", and ADR-0010
repeated it for owners whose resource delegations a server verifies at
every request. ADR-0012 added a case: a witness can follow an identity only
while its whole history fits in one log.

Acceptance criteria: an identity whose history does not fit in a bundle can
be judged (AC1); one history, held once, serves the outer run and every
embedded run of a call (AC2); bundles, key events and identifiers do not
change, and no bundle names something outside itself (AC3); verification
stays offline and never reads a clock, and nothing is fetched (AC4);
supplying a log gives exactly the result of putting its events in the
bundle (AC5); no step ever fails because of something that a verifier
merely trusts, and a result says when it rests on such a thing (AC6); the
checks of a later rotation stay exact wherever it attaches: signers, no
promotion, declarations that reach back, forks from an old state, witnesses
(AC7); two implementations written from the text alone produce the same
bytes (AC8); the cost of a run is bounded, and the part that a stranger can
cause stays small (AC9).

### Why a trust input is unavoidable

A `did:warded` commits to its inception only. That a later state is
authorized is proved by one thing: the signatures of rotation keys that the
state before it committed to, salted. Nothing in the primitives of Warded
(SHA-256, Ed25519, `warded-jcs-v1`) compresses a chain of authorizations. A
verifier that skips the states 1 to c therefore trusts somebody for them.
The question is only whom:

| Who vouches for the skipped states | Judgement |
|---|---|
| The verifier itself, which verified them earlier | **Chosen**: a key snapshot that it makes from the logs |
| The identity's current keys, signing "my state is S" | Rejected: circular. The history is what proves these keys, and a thief of the current rotation keys could rewrite it by leaving a declaration out |
| A key fixed at the inception to sign summaries | Rejected: an authority above every rotation, the "absolute root able to rewrite years of history" that ADR-0009 (D3) refused. Existing identities could not adopt it |
| Witnesses that the identity designates | Rejected: circular as well. Their designation is part of the skipped history (ADR-0012) |
| Witnesses that the verifier chooses | Not in `warded/0.8`: it would specify trust in operations nobody runs. It needs a new object and its own ADR |
| A succinct proof that the history was verified | Rejected: new primitives, and not implementable twice by hand from the text |

Logs need no trust, since they are the events themselves. They can be
shared without being compacted, but then the work of a verifier grows with
the history, and quadratically: the no-promotion rule compares each new op
key with the commitments of every ancestor. This is why both mechanisms
exist.

## Prior art

Analogies only: nothing normative depends on them.

| System | Taken | Left |
|---|---|---|
| TUF | A client keeps the last root that it trusted and walks forward from it, version by version, never again from the first one: a key snapshot is extended from the previous one | Roles, expiry metadata |
| Light clients and nodes started from a checkpoint that their operator supplies (weak subjectivity, `assumeutxo`) | An explicit input, chosen by the user, that skips the signatures of old history; everything after it is checked in full | Consensus |
| Sigstore | Trust material is supplied by the verifier and never taken from the bundle that it judges | A transparency log |
| KERI | The validator, not the controller, chooses whom it trusts for what it did not see; duplicity once seen is never unseen | Watchers, signed key state notices, networks of witnesses |
| Certificate Transparency, C2SP checkpoints | A short identifier for a state, which two parties can compare | Merkle trees: the log of one identity is short and authenticates itself |
| Keybase signature chains | Old links kept without their payload, which is fetched when a statement needs it: the origin of "seals on demand" | A server that anchors the chains |

## Decision

1. **Two optional inputs of the verifier.** Verify (RFC-0004),
   VerifyNegotiation (RFC-0005) and VerifyRequest (RFC-0007) take a
   **supplied key history** beside the bundle and `at`: key event logs, in
   the existing format of RFC-0002 §8, and key snapshots. It is never read
   from a bundle, no bundle names it, and an absent history changes nothing
   (RFC-0002 §6.6).
2. **The key snapshot.** An object `{type, identity, records}` of type
   `"warded.key-snapshot"`, unsigned and without `spec`, with one record
   per key event from the inception to an **anchor**. A record holds
   `event`, `nonce`, `key`, `next`, `compromised` and, for a witnessed
   event, `witnesses`: what later checks and judgements read. It leaves out
   signatures and seals. `snapshot_id` identifies it, under one new hash
   tag (RFC-0002 §5.12, RFC-0006 §5).
3. **Making and checking one.** SnapshotKeyEvents makes the key snapshot of
   an identity from a log, on top of an earlier one if there is one; its
   output is one exact byte string. CheckKeySnapshot checks the form of a
   key snapshot, its binding to the identity and that its events are
   distinct. Both are normative entry points (RFC-0002 §8.1, §8.2).
4. **The history is checked first and alone.** Steps H1–H6 run after the
   check of `at` and before the bundle is parsed: limits, the form of each
   document, every signature of the supplied events once, and the key steps
   on the history alone. A failure is a **usage error**: no result.
5. **Presented key events.** The key steps then run on the events of the
   bundle followed by the supplied ones. A supplied copy of an event that
   the bundle holds is dropped, and the bundle's own copy decides (K3).
   Records join the tree of key events (K8a): a rotation can attach to a
   record, and a record is replaced by the event that covers it.
6. **A defect against a record is a conflict, not a failure.** If a
   presented event contradicts the record that it covers (KC), or a
   rotation whose chain goes through a record is not authorized (K9), the
   identities concerned are in **conflict**: every judgement of theirs
   notes `E_KEY_SNAPSHOT_CONFLICT`, INDETERMINATE (KS0). A defect among
   presented events alone fails as before.
7. **One history per call.** Every embedded RFC-0004 run receives the same
   history as the outer run. The key events of the outer bundle still never
   reach an embedded one (ADR-0009, confirmation 9), and witness
   checkpoints are never part of a history.
8. **Reporting.** A new result member, `key_snapshots`, lists the
   `snapshot_id` of each supplied key snapshot whose identity was judged,
   in the results of the three entry points, in each candidate result, and
   in the `agreement` summary of a request result for the embedded run
   (RFC-0002 §7.5, RFC-0007 §9.2; clarification 22).
9. **Limits.** 16 logs, 16 key snapshots, 768 supplied events after
   merging, 1024 records per key snapshot. RFC-0002 §6.4 derives the
   bounds: 1 590 784 `nextdigest` computations per run, of which the
   rotations of the bundle cost at most 496 000.

New codes: `E_KEY_SNAPSHOT_CONFLICT` (INDETERMINATE; also an error of
SnapshotKeyEvents), and `E_KEY_SNAPSHOT` and `E_KEY_SNAPSHOT_LIMIT`, which
only the two new entry points produce.

### What follows

RFC-0002 §5.12 states three properties, which the conformance suite tests:

- **E1.** A supplied log gives the result of the same events in the bundle
  and in every bundle embedded in it.
- **E2.** A key snapshot gives the result of the history that it
  summarizes, with three differences: it is reported; a defect that only a
  record shows is INDETERMINATE instead of INVALID; and a seal of a
  summarized rotation counts only if that rotation is presented.
- **F.** Once the history passed H1–H6, every failure of a key step and
  every conflict involves a key event of the bundle. A defect of the
  verifier's own store never touches an unrelated bundle.

A fourth one follows for the verifier that keeps what it accepted: nobody
can take it back to an older state of an identity, witnessed or not, by
leaving key events out (the floor of RFC-0002 §9.3; clarification 24 for a
fork).

## Maintainer decisions (2026-12-10)

The maintainer took every recommendation of the M6 integration plan.
Decisions M6-1 to M6-3 are recorded in ADR-0011, and M6-4, M6-5 and the
part of M6-9 on key freshness in ADR-0012.

### M6-1 and M6-2, applied here

Compaction ships in the one `warded/0.8`, after witness checkpoints and
never before them: a key snapshot that did not know the witnesses of an
identity would switch off its freshness. By M6-2, what is frozen for key
events is the outcome of K1–K9, not their text. The new input and the steps
that read it (H1–H6, the merge of K3, K8a, KC and the conflicts of K9) are
allowed because without a history they do nothing: every list of key events
keeps the outcome that it had. Rejected: keeping the text of K1–K9 and
wrapping it in separate steps (the same behaviour, longer and harder to
read), and a separate family of entry points (it duplicates the key steps
in every verifier).

### M6-6: What replaces long histories, and how it reaches the verifier

Chosen: option A, two optional verifier inputs, never read from a bundle.

| Option | Trade-off | Outcome |
|---|---|---|
| **A. Supplied key event logs, which prove themselves, and key snapshots, unsigned summaries that the verifier makes itself with a normative, deterministic SnapshotKeyEvents and extends as events arrive; the same history for every embedded run** | Bounded cost, and no change to bundles. A result depends on an input outside the bundle, as it already does on `at`. A key snapshot is a trust input: results report it, and anyone who has the logs makes it again to audit it. A third party needs the same logs to reproduce a result. | Chosen |
| B. Supplied logs only | No trust input. But the work grows with the whole history (about 2 × 10⁹ `nextdigest` computations at the sequence limit of 65 535), and nothing is compacted: the debt stays. | Rejected |
| C. Key snapshots only | Fewer rules. But every reduced bundle needs a trust input, and later events, fork branches and sealing rotations have to be edited into every bundle. | Rejected |
| D. In the bundle: references to logs or summaries, or summaries signed by the identity | Explicit and portable. But references change every bundle format and add outcomes for a missing one, and signed summaries are circular or need an authority above every rotation. | Rejected |

Sub-variants considered within A:

| Question | Chosen | Rejected |
|---|---|---|
| Whether outer key events may reach embedded bundles instead | No: the verifier's own history reaches them | Yes: it reverses confirmation 9 of ADR-0009, and an embedded result would depend on the bundle around it |
| Where the logs travel | Beside the bundle, in the existing log format, any number of segments | A new container object, which adds a format for the same semantics |
| Status of SnapshotKeyEvents and CheckKeySnapshot | Normative, with identical bytes from every implementation, so that an auditor can compare `snapshot_id` | A private cache of each implementation: not portable, not testable, not auditable |

### M6-7: What a key snapshot contains

Chosen: option A, one record per event.

| Option | Trade-off | Outcome |
|---|---|---|
| **A. One record per event: `event`, `nonce`, `key`, `next`, `compromised`, and `witnesses` for a witnessed event; no seals, no signatures** | A later rotation is checked exactly, wherever it attaches: signers, no promotion, declarations that reach back, forks below the anchor. A witnessed identity stays witnessed and can be summarized. The fields are claims, so a presented event that disagrees with its record is a conflict. A seal of a summarized rotation needs that rotation presented. | Chosen |
| B. The payloads with their seals, without the signatures | The identifiers can be computed again, so nothing is a mere claim. But seals fill the object at about 14 000 per MiB, which brings the limit back for each identity. | Rejected |
| C. Records without `witnesses`, and witnessed events never summarized | The design made without ADR-0012. An identity that adopts witnesses could never be summarized again, or its key snapshot would silently switch off its freshness, which fails unsafe. | Rejected |
| D. The latest state and aggregates (the set of declared keys, a count) | The smallest. But forks below the anchor and promotions can no longer be detected, which fails unsafe. | Rejected |

### M6-8: What a supplied history may change in a result

Chosen: option A. A defect that only a key snapshot shows is INDETERMINATE,
and a defect of the history alone is a usage error.

| Option | Trade-off | Outcome |
|---|---|---|
| **A. Logs act exactly as if their events were in the bundle. A defect found only against a key snapshot is INDETERMINATE `E_KEY_SNAPSHOT_CONFLICT`. A key snapshot can change whether a result is INVALID only through the judgement of keys, as the events that it summarizes would. A defect of the history alone gives no result. An unsupported supplied element is noted as in a bundle.** | No key step ever fails because of a trust input, and the verifier's own defects never reach an unrelated bundle. Costs: a longer statement of what INVALID depends on, and an element of a later format in a verifier's store makes its results INDETERMINATE until it is removed. | Chosen |
| B. Exact equivalence: a defect against a record is INVALID with the code of K9 | The shortest text. But a false or damaged key snapshot makes honest bundles INVALID in a way that nobody else can reproduce. | Rejected |
| C. A, and a key snapshot never widens a revocation | "INVALID never depends on a key snapshot" would hold literally. But genuine revocations signed by superseded keys would be missed, which fails unsafe. | Rejected |
| D. Unsupported supplied elements dropped without a note | Quieter. But a declaration in a later format would be ignored silently, which fails unsafe, and a supplied log would no longer equal the same events in the bundle. | Rejected |

### M6-9 (part): Reporting, a new member `key_snapshots`

Chosen: option A. The member for key freshness is recorded in ADR-0012.

| Option | Trade-off | Outcome |
|---|---|---|
| **A. A new member of the RFC-0004, RFC-0005 and RFC-0007 results, and of candidate results: the `snapshot_id` values, sorted, of the supplied key snapshots whose identity has a report; `null` exactly when `identities` is `null`** | A result shows that it rests on a trust input, and which one. The six-key identity report, the output of VerifyKeyEvents and the `keys/` vectors do not change. Cost: one more key in every result. | Chosen |
| B. An `anchor` member in every identity report | One place. But it changes the output of VerifyKeyEvents and every `keys/` vector. | Rejected |
| C. No member: whoever keeps evidence names the history | The smallest. But a result alone would not show that it rested on a trust input. | Rejected |

## Designer choices (not maintainer decisions)

Taken as the design recommended; each can be revisited only under a new
`spec` value or, for the frozen format, under a new `type`.

- **Names.** "Key snapshot", never "key state" or "checkpoint": the codes
  `E_KEY_STATE_STALE` and `E_KEY_STATE_CONFLICT` and the word "checkpoint"
  belong to witnesses (ADR-0012), and an object, a code and a result member
  with the same name but another meaning would mislead.
- **A type outside the reserved family** `warded.key-event.*`: a key
  snapshot placed in `key_events` is `E_SCHEMA`, not a note.
- **No redundant member in a record**: no `sequence` (the index), no `prev`
  (the record before), no `kind`.
- **Copies of one event in the history must be identical.** Two copies can
  differ in their signatures, and K9 can accept one and reject the other:
  with "the first copy wins", the order of the logs would decide a verdict.
- **The bundle's own copy always wins** over a supplied one, usable or not,
  as in a bundle that somebody completed by hand and merged by `event_id`.
- **The history is checked as a whole**, not log by log: two logs can each
  pass alone and hold an unauthorized rotation together, which would make
  every run INVALID, whatever its bundle.
- **A conflict marks the identity that the failing rotation names and the
  one of its parent.** Either may be the one that is lied about.
- **A fork is never summarized.** SnapshotKeyEvents stops at
  `E_KEL_DUPLICITY`; the verifier keeps the logs of both branches and
  supplies them, so that every run sees the fork.
- **No checkpoints in the history** (`witness_checkpoints` stays a member
  of bundles): a checkpoint is evidence for one decision at one time, and
  nobody recorded a need to supply it. A checkpoint may name an event that
  only the history holds or summarizes.
- **No member for key snapshots in a checkpoint.** Its six members are
  frozen (ADR-0012, M6-5).
- **The newest known tip governs** the witnesses of an identity, also when
  only the supplied history holds it, as when it is in the bundle.
- **Limits.** 2048 records would allow half as much history again, but a
  run would cost up to about 2.6 million `nextdigest` computations, and
  2048 records with three witnesses each would no longer fit in 1 MiB.
  Segmented key snapshots would lift the limit altogether, but need rules
  for chaining them and a normative cache.
- **Witnesses use the same object.** A witness checks a new event against
  its own key snapshot, so it can follow an identity beyond one log
  (RFC-0002 §5.11, WO-1).
- **Reference tooling.** `warded-verify` takes `--key-events` and
  `--key-snapshot`, and has `keys snapshot` and `keys check-snapshot`;
  `warded-witness` keeps a key snapshot per identity. The Go functions of
  `warded/0.7` keep their signatures, with variants that take a history.

## Alternatives rejected

| Alternative | Why |
|---|---|
| Raising the limit of 256 key events per bundle | Larger bundles for everybody, copies in every embedded bundle, and quadratic work that a stranger can cause; it moves the limit without removing it |
| A new identifier with a link to the old one, for an identity that is full | Changes the actor: RFC-0004 A7.4 forbids replacing a participant, and ADR-0009 (D6) refused links |
| Merkle trees over key event logs | The log of an identity is short and authenticates itself: a tree adds a construction and removes no trust |
| Signed key snapshots, by the identity or by witnesses | See "Why a trust input is unavoidable" |
| Fetching a missing log at verification time | Verification is offline (AC4). A missing event is already INDETERMINATE (`E_KEL_MISSING`), which fails safe |
| Checking each supplied log alone, dropping what is unusable, keeping the first of two copies | Each breaks E1, or lets the order of the inputs decide a verdict |
| Judging a fork below the anchor as duplicity for every key of the identity | Statements by keys introduced before the fork would stop counting, unlike in a full verification (ADR-0009, scenario S5) |

## Threats considered

| Threat | Outcome |
|---|---|
| A presenter withholds the newest key events | Unchanged above what the verifier holds: bounded for witnessed identities (ADR-0012), unbounded otherwise |
| A presenter shows an older chain to a verifier that knows a newer one | Closed: what the verifier supplies is in every run. An older chain with a fork is the case of old rotation keys, below |
| Someone gives a verifier a false key snapshot | A matter of trust: the verifier makes its own. A false one can be caught by real events (conflict, or a fork), is named in the result, and does not survive an audit from the logs |
| A holder of old rotation keys forks the identity below the anchor | Detected and judged as in a full verification: the branch attaches to a record. The keys introduced before the fork still count, and without witnesses if the state that the branch starts from designates none (clarification 24) |
| A thief gets its branch summarized first | The owner's branch is then seen as a fork (`E_KEL_DUPLICITY`), never replaced silently |
| A stolen op key is promoted to rotation key, or the reverse | The checks stay exact over all the ancestors, summarized or not |
| Junk attached to a summarized event | A conflict of the identities concerned, and of no other |
| Junk in the verifier's own store | A usage error at the next call, before any bundle is read. A rotation whose parent only a bundle holds acts as if that bundle held it. Importers store neither |
| A chosen order or a doctored copy among the supplied logs | No effect on a verdict: copies must be identical, and order changes at most which document is reported |
| Exhausting a verifier | The history costs a fixed amount per call, and every run is bounded; the rotations of a bundle cost at most 496 000 `nextdigest` computations per run (clarification 20 for a false key snapshot) |
| A key snapshot sent inside a bundle | `E_SCHEMA`: no member takes one |
| Mixing protocol versions | Key snapshots carry no `spec` and have their own type and tag; a `warded/0.7` verifier never sees a history, and notes the gap of a bundle that relies on one |

## Residual limits and risks

- **Lifetime.** A run judges an identity from at most 1024 records and 1024
  presented key events: about 2048 key events in all, 39 years at one
  rotation a week (RFC-0002 §9.7). Beyond that, the holder moves to a new
  identity, or a larger format is defined.
- **Reproducibility.** A third party needs the logs, or trusts the key
  snapshots, to obtain the same result. Whoever keeps a result as evidence
  keeps the history with it.
- **Seals on demand.** An assembler that relies on a verifier's key
  snapshot has to deliver the older rotations that seal statements of the
  bundle. Forgetting one is INDETERMINATE, and narrows a revocation by a
  key later declared compromised.
- **The verifier's store.** Whoever can change it can change what is
  judged, and restoring an old copy lowers the floor. The protocol cannot
  see either.
- **Elements of a later format** in a supplied log make every result
  INDETERMINATE until they are removed. The alternative, ignoring them,
  would hide a declaration.

## Explicit statements

Guaranteed by `warded/0.8`:

- With no supplied key history, every verdict and every code is the one
  without this change. Results gain `key_snapshots`, `[]` or `null`,
  and so does the `agreement` summary of a request result.
- INVALID and the INVALID code depend only on the bundle bytes and the
  supplied key history, never on `at`.
- No key step fails because of a record. A key snapshot changes whether a
  result is INVALID only through the judgement of keys: which delegations a
  status revokes, and which chains are resolved far enough to be found
  defective.
- A supplied log gives the result of the same events in the bundle.
- A run that used a key snapshot names it in its result. The result of a
  request bound to an agreement has one list for the run of the request, and
  one in its `agreement` summary for the embedded run (clarification 22).
- Two implementations make the same bytes from the same log, and
  `snapshot_id` identifies them.

Not guaranteed:

- that a supplied key snapshot is true: the verifier that supplies it
  vouches for it;
- that the supplied history is complete or current, or that another
  verifier holds the same one;
- that a bundle says which history it relies on: a missing event is noted,
  nothing more;
- anything about a history of more than about 2048 key events.

## Editorial choices recorded

- RFC-0002: §5.12, §6.6, §8.1, §8.2 and §9.7 are new, and steps K8a and KC,
  numbered so that no existing step changes its number. H1–H6 are defined
  once, in §6.6, and referenced by RFC-0004 §8.1, RFC-0005 §9.1 and
  RFC-0007 §8.1.
- "Presented key events", which meant the elements of `key_events`, now
  means those and the supplied ones. Text that named "the bundle's key
  events" as what a key is judged against says "the presented key events".
- The version histories have one entry per document for `warded/0.8`,
  shared with ADR-0011 and ADR-0012.
- ADR-0009, ADR-0010, ADR-0011 and ADR-0012 carry dated notes pointing
  here.

## Clarifications made while specifying

None changes a decision above. Clarifications 15 to 19 were made when the
Go reference verifier and the clean-room TypeScript verifier, written
independently from the text, were compared, 20 to 23 when the three
parts of `warded/0.8` (ADR-0011, ADR-0012 and this one) were tested
together in the same way, and 24 when the whole was reviewed.

1. **Records can lie, so chains can loop.** A false key snapshot and a real
   event can together make `prev` links that form a cycle. `Anc(R)` is
   therefore defined as a set, and KC finds a contradiction in every such
   case (RFC-0002 §6.2 to §6.4).
2. **An identity in conflict has no state.** KS0 comes before every other
   rule of KeyState: the identity report has its null form, no seal counts,
   and the identity has no witnesses. Its op keys stay known, for the
   polarity of revocations and for step C14a.
3. **S8 under a conflict.** A status is noted `E_KEY_SNAPSHOT_CONFLICT`
   only when its key is not one of the issuer's chain, as for the other
   codes (ADR-0009, confirmation 5). A rotation in conflict stays in the
   chain, so its op key can still revoke the delegations that the same key
   signed, and nothing more.
4. **What a key snapshot can change.** The integration plan said: only
   which delegations a status revokes. There is a second effect: once a key
   snapshot, or a log, establishes the key of a delegation, C10 goes on,
   and C11 to C14 can fail a chain that was not examined before. RFC-0004
   §9.1 states both. Key events added to a bundle always had both.
5. **Usage errors come first.** `at` is checked, then the history, then the
   bundle: a call with a defective history has no result even if its bundle
   is INVALID.
6. **Two notions of coverage.** An event that K4 marks unusable covers no
   record: the record stays in the tree on its own, and the note of K4
   stays. A bundle that holds such a copy of a summarized event is
   therefore judged with the key snapshot where the logs would leave a gap;
   E2 excludes the case.
7. **A rotation attached to a false record.** A supplied rotation can pass
   H6 only because a false record vouches for its parent: a record that
   names an event of another identity, or that commits to other rotation
   keys than the event it names. A run that holds the event itself, with
   its chain, finds the rotation among presented events. The rotation
   fails K9 there, and the run is INVALID, exactly as if the bundle held
   it (E1).
   `agreement/737-kel-history-snapshot-false-record-joint-authority` pins
   the second case.
8. **The identities in conflict** can include one that no key snapshot
   describes: the identity that an unauthorized rotation claims. Its report
   has the null form, and `key_snapshots` lists nothing for it.
9. **A defect in the embedded run only.** A supplied rotation can be
   dangling on its own and in the outer run, and fail K9 with the key
   events of an embedded bundle. That run is INVALID: a candidate is then
   not accepted, and a request bound to the agreement is INVALID
   `E_AGREEMENT` (RFC-0007 §8.7).
10. **A newer tip and freshness.** When the supplied history holds a
    rotation that the bundle lacks, the witnesses that it designates count.
    A checkpoint of an earlier event by a witness that is still designated
    keeps counting; only a change of witnesses, or the absence of
    checkpoints, makes the identity stale.
11. **SnapshotKeyEvents** checks its arguments first: an `identity` or
    `anchor` that is not well formed is a usage error, as `at` is. Its
    limit also covers the size: a key snapshot of more than 1 MiB could not
    be supplied, so making one is `E_KEY_SNAPSHOT_LIMIT`.
12. **S3 binds the first record only.** The other records are claims.
    CheckKeySnapshot does not try to find contradictions among them, and
    says VALID of the form, not of the content.
13. **Reuse of the checks of the history.** A verifier may skip K9 in a run
    for a supplied rotation that passed it in H6, as long as KC marked
    nothing in the run. This is an optimization that changes no outcome
    (RFC-0002 §6.4).
14. **A larger format is a new type.** The outcomes of CheckKeySnapshot are
    frozen like those of K1–K9 (RFC-0002 §5.8): a key snapshot of 1025
    records stays `E_SCHEMA` for this type.
15. **SnapshotKeyEvents looks for the identity before conflicts** (N2
    before N3), where KeyState does the opposite (KS0 before KS1). When
    nothing of `identity` is left to summarize, what its caller needs to
    know is that the key events are missing. The order was in the text;
    RFC-0002 §8.2 now says that it is intended.
    `snapshots/073-snapshot-base-names-rotation` and
    `agreement/734-kel-history-snapshot-names-rotation` pin the two orders
    on the same key events.
16. **Reach of KC.** KC compares every element that covers a record, a
    dangling one too. It marks the identity of the key snapshot, and not
    the identity that the event names where that is another one: the event
    proves the record false and says nothing against its own identity.
    RFC-0002 §6.2 and §6.3 now say both.
17. **A rotation in a loop is its own ancestor.** `Anc(R)` then holds `R`
    (clarification 1). No outcome depends on it, since the clauses of K9
    also test `R` against its own members (RFC-0002 §6.3).
18. **What clarification 13 lets a verifier reuse** is the check of one
    element, not of an `event_id`. Where the bundle holds another copy of a
    supplied rotation, K3 keeps that copy, whose signers can differ, and K9
    checks it. RFC-0002 §6.4 now says so, and
    `agreement/729-kel-history-log-own-copy-signers` pins it.
19. **Rules that no vector showed.** The two verifiers already agreed on
    every vector and on every case of the conformance runner, and the
    comparison changed neither. It found rules that a verifier could break
    without failing a vector. `agreement/728` to `737` and `snapshots/073`
    to `076` pin them: H4 compares canonical bytes; the bundle's copy
    decides (K3); KC reads `nonce` and `prev`, covers a dangling element
    and marks one identity; KS0 comes before the rules on missing key
    events; K9 goes on after a conflict and is not skipped once KC marked
    one; C14a reads the op keys of an identity in conflict; N2 comes before
    N3, and a gap before a fork; N5 counts bytes too, up to exactly 1 MiB.
    `testvectors/README.md` also says when a file that `keys snapshot
    --out` cannot write is a usage error.
20. **The bounds when a key snapshot is false.** RFC-0002 §6.4 counts, in
    one chain, the records of one key snapshot. Elements that contradict
    false key snapshots can join the records of all 16 into one chain. The
    clean-room verifier then computed about 16.5 million `nextdigest`, more
    than ten times the bound of a run, and the Go verifier exceeded it too,
    in some orders of the key events. No outcome was wrong and no figure
    changes. RFC-0002 §6.4 now says which checks an implementation can
    leave out to stay within the bounds, and both verifiers do so. It also
    says what 496 000 counts: the cost of the bundle's own rotations. A
    bundle can make a run examine supplied rotations as well, by completing
    a chain that the history leaves dangling or by contradicting a key
    snapshot (clarification 13), within the bound of the run.
21. **Both conflicts on one identity.** An identity can be in conflict with
    a key snapshot while a checkpoint names a key event that the run lacks.
    KS0 decides, and an identity in conflict with a key snapshot has no
    witnesses (clarification 2): the code is `E_KEY_SNAPSHOT_CONFLICT`, and
    `key_freshness` has no entry for it. The rule was in the text;
    `agreement/744-x-conflicts-one-identity` pins it.
22. **Each `key_snapshots` is the list of one run.** The list of a bound
    request is that of the run of the request bundle. It can be empty
    although the agreement was judged with a key snapshot, for example of
    the counterparty, and the `agreement` summary did not say so: whoever
    audited a bound request had to verify its embedded bundle too. The
    maintainer decided on 2026-12-22 that the summary also carries the
    `key_snapshots` of the embedded run, in the same form and order; the
    list of the request does not change (RFC-0007 §9.2). No input, verdict
    or code changes. `request/261-x-request-bound-conflicts` and
    `request/271` to `275` separate the two lists: used by the embedded run
    only, by the run of the request only, by each its own, by both, and by
    neither. RFC-0002 §5.12 and §7.5, RFC-0007 §9.1, §9.2, §11.8, §11.9 and
    §13, and the explicit statements above say what each list holds.
23. **C10 to C14 read the supplied key history.** RFC-0007 §8.6 still said
    that they depend only on the bytes. It now says the same as RFC-0003
    §10.4 and RFC-0007 §9.1.
24. **The floor and forks.** RFC-0002 §9.3 and §9.7 and this ADR said that
    no presenter can take a verifier back to an earlier state than the one
    it holds. That is true of leaving key events out, not of adding one: a
    fork signed by m rotation keys of an earlier state ends the chain at
    that state in every run that has it, whatever the verifier supplies. The
    keys introduced up to it count as superseded, as without a history
    (ADR-0009, scenario S5), and without the witnesses that a later rotation
    adopted (ADR-0012, clarification 9); a declaration that the verifier
    holds still applies. The texts now say so. RFC-0002 §11 also says to set
    aside a log that holds an element of a later format, where it said to
    drop it: the element may be a declaration.

## Deferred items

| Item | Milestone or condition |
|---|---|
| Key snapshots signed, or accepted on the word of witnesses that the verifier chooses | Later, if somebody operates them; a new object and its own ADR |
| Key snapshots of more than 1024 records | Later, if an identity comes near the limit; a new `type` |
| Witness checkpoints as part of the supplied history | Later, if needed; it changes no format |
| Key snapshots in `warded-verify keys merge`, to drop the events that a verifier holds from a bundle | Tooling |
| Storing key snapshots, importing logs in order, supplying them at every verification, and naming the history in evidence | warded-mcp, after its move to `warded/0.8` |
| Selective disclosure of key events | Later (ADR-0009) |

## Debt discharged

| Recorded debt | Now |
|---|---|
| An identity is judged only in a bundle that holds its chain from the inception (ADR-0009) | Discharged: a key snapshot or supplied logs stand for the history |
| 256 key events shared by every identity of a bundle, within 1 MiB (ADR-0009, ADR-0010) | Discharged: the history leaves the bundle; the latest events and the sealing rotations remain where the verifier needs them |
| Logs shared by reference across bundles (ADR-0009) | Discharged: one history per call serves every run |
| Seal capacity, about 13 000 per bundle (ADR-0009) | Discharged: a run needs only the rotations that seal what it judges |
| A witness follows an identity only while its history fits in one log (ADR-0012) | Discharged up to the limits above |

## Consequences

- RFC-0002: §1, terminology, §5.8, §5.9, §5.11 (WO-1, WO-5), new §5.12, §6
  (K3, new K8a and KC, K9, the derived state and its bounds), new §6.6,
  §7.1 (KS0), §7.3, §7.5, §7.6, §8, new §8.1 and §8.2, §9.1 to §9.5, new
  §9.7, §10, §11 and §12.
- RFC-0003: §2, §4.2, §5.2, §8, §10.1, §10.4, §11.1, §11.3, §11.4, §12, §14
  and §15. No object and no step changes.
- RFC-0004: §1 to §3, §6.2, §7, §8.1, §8.4, §8.4a, §8.6 (S8), §9.1 to §9.3,
  §11 to §13 and §14.1.
- RFC-0005: §1, §3 (P-d), §6.3, §7.1, §7.2, §9.1, §9.4, §9.8 (O4), §9.10,
  §10.2, §11.1 to §11.3, §13 to §18, §20 and §21.1.
- RFC-0006: §2 (one document at a time) and §5 (one hash tag, the paragraph
  on formats without `spec`).
- RFC-0007: §1 to §3, §5.1 to §5.3, §8.1, §8.5, §8.6, §8.7 (QA step 2),
  §9.1, §9.2, §10, §11.1, §11.5, §11.8, §11.9, §12.1 to §12.3, §13, §15 and
  §16.
- A verifier gains H1–H6, the merge at K3, K8a, KC, the conflicts of K9 and
  KS0, the two entry points and one result member. Existing vectors keep
  their bytes, verdicts and codes; `agreement/`, `negotiation/` and
  `request/` gain `key_snapshots` in their expected results; `keys/` does
  not change. New vectors supply a history, and a new category `snapshots/`
  covers the two entry points (`testvectors/README.md`, "Required coverage
  for M6 key snapshots"). The conformance runner tests E1 and E2 on the
  existing vectors.
- Assemblers may leave out of a bundle what its verifier holds. Until
  relying parties keep key histories, they SHOULD go on including whole
  chains (RFC-0002 §5.9): a `warded/0.8` verifier without a history judges
  them as before.
- Revisiting the decisions above requires a new `spec` value. Changing the
  key snapshot requires a new `type`.
