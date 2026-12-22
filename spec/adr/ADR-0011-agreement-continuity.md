# ADR-0011 — Agreement continuity across protocol versions (M6)

- Status: Accepted (2026-12-10, maintainer decisions M6-1, M6-2 and M6-3
  below; specified in RFC-0004, RFC-0005, RFC-0007, RFC-0003, RFC-0002
  and RFC-0006, `warded/0.8`).
- License of this document: CC-BY-4.0
- Protocol version: `warded/0.8`, which supersedes `warded/0.7`. The same
  bump carries the other M6 protocol topics, witness checkpoints
  (ADR-0012) and compaction of key event logs (ADR-0013), each recorded in
  its own ADR (M6-1).
- Discharges: the cross-spec continuity debt of ADR-0008 (decision D4)
  for agreements, and, by construction, the part of the ADR-0009
  continuity debt that concerns seals.
- Related: ADR-0007 (decision D3: one supported `spec` value per
  verifier), ADR-0008 (decisions D1 and D4), ADR-0009 (decision D5:
  key events without `spec`; "Debt recorded"), ADR-0010 (the debt restated
  for `warded/0.7`), RFC-0004 §4.1, §4.1.1, A7, §10.2 and §14.1

## Context

Each protocol version supports exactly one `spec` value (ADR-0007, D3),
and `spec` is inside every hashed object. Up to `warded/0.7`, every bump
therefore gave every agreement a new `version_id` and a new
`agreement_id`: an agreement made under the previous value could not be
amended, named in a lineage or named as a conflict subject without being
re-minted, which made it a different agreement. ADR-0008 (decision D4)
accepted this only while the protocol was pre-release and no agreement was
deployed, and recorded the debt: "a mechanism must let a version under one
`spec` value name a predecessor under an earlier one (or otherwise carry
an agreement's identity across `spec` values) without bringing back a
per-version compatibility matrix", due before 1.0. ADR-0009 (decision D5)
paid a first instalment for identities only: key events carry no `spec`
member, so `did:warded` identifiers survive every bump; seals, which cover
a statement's `spec`, stayed in the debt. ADR-0010 restated the debt for
`warded/0.7`.

Since M5 the debt is no longer theoretical: the warded-mcp gateway stores
`warded/0.7` agreements and binds resource delegations to them. The next
bump, `warded/0.8`, would orphan them.

Facts verified for the design:

- The agreement schema has only widened since `warded/0.1`: `base`,
  `depends_on`, `resolves` and versions 2–32 came with `warded/0.5`,
  `did:warded` actors with `warded/0.6`, and `warded/0.7` changed nothing
  in the agreement object.
- All 231 distinct agreement objects of the committed vectors of every
  earlier version pass the current A1–A5 once relabelled, and their `vid`
  and `agreement_id` reproduce.
- `vid = hashref("warded/v1/agreement-version", x)` has not changed since
  `warded/0.1`; the `v1` of a tag names a construction, not a protocol
  version (RFC-0006 §5).
- RFC-0004 A7 already treated lineage elements as structure: A1–A5, no
  acceptance, and `consent`, `depends_on`, `resolves` and `origin` without
  effect. ADR-0008 (decision D1) already says that earlier versions need
  not be shown accepted.
- No released software ever stored a `warded/0.1` to `warded/0.6`
  agreement: the gateway first stored agreements under `warded/0.7`.

Acceptance criteria: an agreement keeps its `agreement_id` when amended
under a later value (AC1) and can be named in a lineage, as a conflict
subject, as an instrument and as a dependency target without re-minting
(AC2); no per-version rules, and one bundle `spec` per verifier (AC3);
offline, deterministic verification, INVALID never depending on `at`,
stable codes (AC4); implementable from the text alone by both verifiers
and testable with hand-written vectors (AC5); the next bump must not
orphan identities again (AC6); no actor loses a veto and no old statement
counts under new rules (AC7); the smallest design that meets AC1–AC7
(AC8).

## Decision

1. **Continuity set.** Each protocol version has a constant continuity
   set: the `spec` values an agreement object may carry where it is read
   in continuity mode. For `warded/0.8` it is `["warded/0.7",
   "warded/0.8"]`. Membership is exact string equality; the rank of a
   member is its index; `warded/0.7` is the floor (RFC-0004 §4.1).
2. **Two modes of A1.** Current mode (`spec` exactly `"warded/0.8"`)
   applies to the agreement of a bundle. Continuity mode (`spec` a member
   of the set) applies to lineage elements (A7.2) and to the agreements
   RFC-0005 reads with `Structure`. Every other rule of A1, and A2–A5, are
   the same in both modes: an object is closed under the current schema
   whatever its label.
3. **Lineage rule.** A7.2 checks each lineage element in continuity mode:
   a label outside the set is INVALID `E_SCHEMA`, permanently. Ranks never
   decrease along the lineage, nor from its last element to the agreement
   (`E_LINEAGE`).
4. **Structure only.** The label is a declaration, like `created_at`: it
   does not show that an element was made, consented to or verified under
   that version. From an earlier-labelled object a verifier reads only
   `type`, `spec` (membership and rank), `version`, `base` and
   `participants[].actor`, and uses its bytes for its `vid`; RFC-0005 does
   not read the `resolves` of an earlier-labelled candidate.
5. **Carry-forward.** An agreement crosses a bump by an ordinary
   amendment: every participant consents, under the current rules, to a
   version n + 1 labelled with the current value whose lineage holds the
   earlier agreement objects byte for byte. Its `agreement_id` is kept;
   its `version_id` is new (RFC-0004 §10.2, informative procedure).
6. **Stability rule** (RFC-0004 §4.1.1), binding on every later version:
   S1 the set is append-only; S2 a later version never accepts less in
   continuity mode, or a lineage that this version accepts; S3 the
   identity constructions and the meaning of `type`, `version`, `base`
   and `participants[].actor` are frozen; S4 a change that cannot meet
   S1–S3 defines a new agreement object `type`, which starts new
   identities; S5 the conformance vectors keep frozen agreement objects of
   every value of the set and verify carry-forwards over them.
7. **Scope.** Only agreement objects cross. Consents, delegations,
   revocation statuses, negotiation geneses and events, and requests carry
   exactly the current value; they are re-issued under each version, never
   re-minted, so no signature or seal made under an earlier version ever
   counts under the current rules.
8. **Archival verification.** A verifier never verifies a bundle of
   another `spec` value (B1). Results under an earlier version come from
   that version's verifier: every release of the Go reference
   implementation is tagged `protocol/vX.Y.Z` (Go module version
   `vX.Y.Z`), the last `warded/0.7` release being `protocol/v0.7.0`
   (RFC-0004 §14.1, RFC-0007 §11.8).

No object member, result key, error code or tag is added.

## Maintainer decisions (2026-12-10)

The maintainer took every recommendation of the M6 integration plan. The
three decisions below concern continuity. Decisions M6-4 to M6-9 concern
witness checkpoints (ADR-0012) and compaction (ADR-0013) and are recorded
there; decision M6-9 (two new result members for key freshness and key
snapshots) adds no member for continuity. Decisions M6-10 to M6-12 concern
the warded-mcp gateway.

### M6-1: Release vehicle — one `warded/0.8`, built on a release branch

Chosen: continuity, witness checkpoints and compaction ship together as
`warded/0.8`, built on a release branch while `main` stays `warded/0.7`
(tagged `protocol/v0.7.0` first). Continuity is mandatory in this bump:
without it, the bump would orphan every `warded/0.7` agreement. A topic
not ready at the cut moves to `warded/0.9`, and compaction never ships
before witnesses. Each bump costs one re-mint of the vectors, one
re-grant by every gateway owner and one unanimous carry-forward per live
agreement, so the topics share one.

Rejected:

| Option | Why not |
|---|---|
| One `warded/0.8`, all or nothing | Same single cost, but the release date is set by the largest topic (compaction). |
| Three bumps in landing order | Three re-mints, three re-grants and three carry-forwards per live agreement. |
| Two bumps: continuity and witnesses in `warded/0.8`, compaction in `warded/0.9` | One extra re-grant and carry-forward, and a 1.0 blocker waits. |
| Continuity alone, as additive text under `warded/0.7` with the set `["warded/0.7"]` | The code path would be dead, and untestable by vectors, until the next bump. |

### M6-2: Frozen formats — freeze outcomes, not text

Chosen: a frozen format freezes the outcomes of its verification, not
the wording of its steps; a new format reuses a tag where its
construction is unchanged, because `type` is inside every hashed and
signed payload, and defines a new tag only where a construction changes.
For agreement objects this is stability rule S4 (RFC-0004 §4.1.1): a
change that cannot meet S1–S3 defines a new agreement object `type`, and
starts new identities. The text of that rule for key events (RFC-0002
§5.8) is written with the witness checkpoints, which first need it
(ADR-0012).

Rejected: freezing the text literally (duplicated derivations and tags,
more text and vectors, no security gain); strict separation into new
entry points (the key event code doubles in both verifiers).

### M6-3: Continuity model — carry-forward amendment

Chosen: option A below, with the floor `warded/0.7` and INVALID `E_SCHEMA`
for labels outside the set: all participants consent, under the new
rules, to a new version whose lineage holds the old agreement objects byte
for byte; `agreement_id` is kept; earlier-labelled objects are checked
with the current schema and contribute structure only; the stability rule
binds every later version; only agreements cross. The prototype changed
the Go reference by about 40 lines and the TypeScript verifier by about
20, and every historical agreement object passed.

| Option | Trade-off | Outcome |
|---|---|---|
| **A. Carry-forward amendment** (structural continuity, one schema for every label, stability rule) | Smallest. Keeps `agreement_id`. Uses one version (of 32) per crossing; any participant can block it; exact references to the old `version_id` must be re-issued. | Chosen |
| B. Frozen core: earlier labels checked only on `type`, `spec`, `version`, `base` and actors, other members opaque | Decouples future schema changes, but opens closed objects: content no verifier ever accepted could pass. Needs a second check function in both verifiers. | Rejected; S2 lets a later version adopt it as a widening if a narrowing is ever needed |
| C. Re-consent in place (an earlier-labelled agreement accepted as the agreement of a new bundle), or per-version verification inside each verifier | Keeps `version_id` and exact references, but freezes every agreement rule per label: the compatibility matrix rejected by ADR-0007 D3 and ADR-0008 D4(B). The clean-room verifier would re-implement every past version. | Rejected |
| D. Agreement objects without `spec`, like key events | Identities survive automatically, but one last re-mint orphans the `warded/0.7` agreements the debt is about, and agreement semantics freeze forever. | Rejected |

Sub-variants considered within A:

| Question | Chosen | Rejected |
|---|---|---|
| Which earlier values are in the set | Floor `warded/0.7`: covers every agreement released software stored; the smallest promise under S2; below-floor vectors keep their outcomes | All values `warded/0.1` to `warded/0.7` (extends S1–S3 to six labels no deployment used and changes seven vectors); none, with a last re-mint of `warded/0.7` agreements (orphans the M5 gateway agreements) |
| Class of a label outside the set | INVALID `E_SCHEMA` at A7.2: no verifier of this version can ever accept it, so the failure is permanent; no new code | INDETERMINATE halt with a new code `E_LINEAGE_SPEC`: signals "maybe a newer verifier", which can never happen for a bundle of this version, and flips existing vectors |
| What crosses a bump | Agreement objects only; statements, negotiations and requests are re-issued, never re-minted; the seal part of the ADR-0009 debt is closed by construction | Keeping the seal sub-debt open for a future seal carry-over nobody asked for; statements without `spec`, which would freeze their semantics forever |

## Designer choices (not maintainer decisions)

Taken as the design recommended; each can be revisited only under a new
`spec` value.

- **Order of labels** (A7.2): ranks never decrease, checked per element
  and once more against the agreement, `E_LINEAGE`. One comparison per
  element keeps declared histories coherent and makes earlier-labelled
  elements a prefix, so a future widening for old labels never applies
  mid-chain. Rejected: no order rule, which allows `[0.8, 0.7, 0.8]`.
- **`Structure` in continuity mode for every role** (RFC-0005 §9.8.1):
  candidates, subjects, instruments and `later_versions`. One definition;
  a rejection of an earlier-labelled proposal stays visible. Rejected:
  subjects only, which needs two definitions and hides the participants of
  earlier-labelled candidates.
- **`resolves` read only from agreements carrying the current value**
  (RFC-0005 §10.4.2). An earlier-labelled candidate can never be ACCEPTED,
  and `resolves` is not frozen by S3. Rejected: reading it always, which
  lists entries that can never be effective and inherits a member's
  meaning across versions.
- **No label in results.** No result key is added: labels are
  declarations, readable from the lineage bytes. Rejected: a
  `lineage_specs` key, which could be misread as verified provenance.
- **Archival verification by release tags** and informative text.
  Rejected: a normative multi-version entry point, which reintroduces
  per-version verification inside the reference and burdens the
  clean-room verifier; nothing, which leaves old evidence reproducible
  only from git history.
- **Gateway support** (warded-mcp, product work): a manual `warded
  agreement continue` built from stored bytes, from the CLI only, with a
  local diff and explicit confirmation, and per-version evidence
  reporting. Rejected: automatic carry-forward drafts on upgrade
  (signing prompts the owner did not initiate); no support (identities
  lost in practice).

## Explicit statements

Guaranteed by `warded/0.8` and, through S1–S3, by every later version:

- An agreement whose version 1 carries a value of the set keeps its
  `agreement_id` across every later bump.
- Crossing a bump cannot drop an earlier actor (A7.4), and every crossing
  is consented unanimously under the rules of the new version. No old
  statement counts.
- Conflicts over earlier-labelled versions can be declared and RESOLVED,
  and their `affected` set is computed (RFC-0005).
- A lineage accepted by one version is accepted by every later one (S2).
- Verification stays offline and deterministic over one bundle.

Not guaranteed:

- that earlier versions were ever accepted (unchanged, ADR-0008 D1);
- that a label tells when, or under which rules, an element was made;
- that a bundle of an earlier version is verifiable by a later verifier:
  it halts at B1, and archival verification uses the earlier version's
  verifier;
- continuity of `version_id`: a carry-forward has a new one, and exact
  references are not migrated automatically (delegation `agreements`
  caveats, `origin` entries naming a `version_id`, `depends_on.version`,
  `resolves.versions` and `resolves.instruments`, decision records);
- continuity of statements, negotiations or requests: they are re-issued;
- currency: the `warded/0.7` version stays VALID for a `warded/0.7`
  verifier and the carry-forward is VALID for a `warded/0.8` one; forks
  across a bump are possible (`supersession: "unchecked"`, EPIC 5);
- participant replacement, for example of a `did:key` by a `did:warded`:
  still impossible (A7.4, EPIC 5).

## Editorial choices recorded

- RFC-0004 §4.1 and §4.1.1 are new. RFC-0004 §14.1 and RFC-0005 §21.1 are
  new; the former RFC-0004 §14.1–§14.6 are now §14.2–§14.7 and the former
  RFC-0005 §21.1–§21.4 are now §21.2–§21.5. References in
  `spec/README.md`, ADR-0005, ADR-0007, ADR-0008, the decision text of
  ADR-0010 and `testvectors/README.md` are updated; historical text,
  including the editorial notes of ADR-0009 and ADR-0010, keeps its
  wording. `interop/ts-verifier/README.md` is brought to `warded/0.8` with
  the TypeScript implementation.
- RFC-0004 §3 states the `spec` rule with two exceptions, lineage
  elements (first) and key events (second).
- ADR-0008, ADR-0009 and ADR-0010 carry dated notes pointing here.
- The frozen `warded/0.7` agreement objects live in
  `testvectors/continuity/warded-0.7/` with a `manifest.json`; they are
  never generated or re-minted (S5). A vector whose bundle carries one
  and whose expected result has its `agreement_id` names it in a
  `fixture` member, and `index.json` lists the fixture directories under
  `continuity` (`testvectors/README.md`, "Continuity fixtures").

## Clarifications made while implementing

Each resolves an ambiguity found when the Go reference verifier and the
clean-room TypeScript verifier, written independently from the text, were
compared; none changes the decisions above.

1. **Self-dependency of an earlier-labelled agreement read by
   `Structure`.** RFC-0005 `Structure` runs A7.1–A7.5 on an agreement read
   in continuity mode, and the `agreement_id` row of RFC-0005 §10.1 named
   the self-dependency check of A7.5 without a mode, while RFC-0004 §4.1
   and §13 ("Semantic drift") say that the `depends_on` of an
   earlier-labelled object has no effect. The two verifiers differed on a
   `warded/0.7` agreement whose `depends_on` names its own `agreement_id`,
   or pins an element of its lineage, used as a candidate or a conflict
   subject: `agreement_id` `null` in the Go reference, the identifier of
   its version 1 in the TypeScript verifier, with the same difference in
   `amends_origin` and `later_versions`. No verdict, ACCEPTED or RESOLVED
   could differ, since such a candidate is never in force. Decision 4
   settles it for the TypeScript reading, and the Go reference now
   follows it: A7.5 reads `depends_on` only from an agreement labelled
   `"warded/0.8"`. This changes nothing for a bundle, whose agreement
   passed A1 in current mode, and the `warded/0.7` agreement keeps its
   `agreement_id`. RFC-0004
   §4.1, A7.5 and §14.1, and RFC-0005 §9.8.1, §10.1, §20 and §21.1 say
   so; `negotiation/260-cont-proposed-0-7-depends-on-own-agreement` and
   `negotiation/261-cont-proposed-0-7-depends-on-lineage-version` pin it,
   and `negotiation/184-amendment-self-dependency` remains the
   `warded/0.8` case (`agreement_id` `null`).
2. **The `agreement_id` row of RFC-0005 §10.1** restated A7.1–A7.5
   without continuity mode or the order rule of A7.2, which only §9.8.1
   stated. It now refers to §9.8.1 for continuity mode, the order rule and
   the condition of A7.5, and lists a label order that decreases among
   the reasons for `null`.
3. **A lineage element whose `spec` is a number.** `warded-json-v1`
   admits integers only (RFC-0006 §2.2), so the number `0.7` fails P1
   (`E_NUMBER`) before A1 runs. The vector of the design for a `spec` that
   is not a string, `agreement/544-cont-element-spec-number`, therefore
   uses the integer `7`, which reaches A1 and fails it in continuity mode
   (`E_SCHEMA`), as RFC-0004 §4.1 requires for any value that is not a
   string. No text changes.

## Deferred items

| Item | Milestone or condition |
|---|---|
| Automatic migration of exact-version references (delegation caveats, `origin`, `depends_on.version`, `resolves`) to a carry-forward | Not planned; owners re-issue them |
| A delegation caveat covering every future version of an agreement (lineage-wide scope) | Later, with its own ADR (unchanged from ADR-0008) |
| Currency, supersession and forks across bumps | Evidence and lifecycle (EPIC 5) |
| Participant replacement in a carry-forward | Evidence and lifecycle (EPIC 5) |
| The gateway's `warded agreement continue` and per-version evidence reporting | warded-mcp, with its move to `warded/0.8` |

## Debt recorded

- **Discipline at every bump.** S1–S5 hold only if each later version
  appends its value, keeps accepting what this one accepts and adds its
  own fixtures. The conformance runner checks the fixtures (S5); the rest
  is a review obligation for every bump.
- **One version per crossing.** Each bump that an agreement crosses uses
  one of its 32 versions, and any participant can block a crossing; the
  earlier version then stays what it was.

## Consequences

- RFC-0004 moves to `warded/0.8`: §3, §4 (`spec` row), new §4.1 and
  §4.1.1, the `lineage` row of §7, A1, A7.2, A7.5 (clarification 1) and
  the closing paragraph of A7, §9.2, §10.2 (amendments across protocol
  versions), §10.3, §11, §13 and the new §14.1, with the archival note.
- RFC-0005 moves to `warded/0.8`: §4, §7.3, §9.8.1 (continuity mode and
  its definitional sentence), §10.1, §10.4.2, §12.4 item 7, §17, §18 (the
  cross-spec continuity row is removed), §20 and the new §21.1.
- RFC-0007 moves to `warded/0.8`: §3, §8.7 step 5, §11.8, §13 and §16.
  RFC-0003, RFC-0002 and RFC-0006 change their `spec` value and gain a
  sentence each (RFC-0003 §7.3, RFC-0002 §5.8, RFC-0006 §5).
- Both verifiers implement the continuity set, the two modes of A1, the
  order rule and the RFC-0005 changes. Every `agreement/`, `negotiation/`
  and `request/` vector is re-minted under `warded/0.8`; vectors that used
  `warded/0.8` as a foreign value now use `warded/0.9`; vectors whose
  lineage elements carry values below the floor keep them and their
  outcomes; new vectors carry forward the frozen `warded/0.7` objects and
  cover the set, the order rule and what continuity does not cover
  (`testvectors/README.md`).
- Gateway owners re-grant after the bump (statements are re-issued), and
  each live agreement needs one unanimous carry-forward to be amended or
  bound under `warded/0.8`.
- Revisiting any decision above requires a new `spec` value, and any
  change to S1–S5 requires a new agreement object `type` (S4).
