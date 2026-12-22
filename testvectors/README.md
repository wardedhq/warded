# Warded conformance test vectors (M1, M2, M3, M4, M2b, M5, M6)

License: CC0-1.0 (see `LICENSE`). Normative references: RFC-0006 (canonical
JSON, time arithmetic, signatures), RFC-0002 (identity, key events, witness
checkpoints, key snapshots, supplied key history), RFC-0003 (delegation,
revocation, resource delegations), RFC-0004 (agreements, verification,
continuity), RFC-0005 (negotiation), RFC-0007 (resource requests). Protocol
version: `warded/0.8`.

The vectors committed in this directory are the `warded/0.8` vectors: 117
`canonical/`, 772 `agreement/`, 278 `negotiation/`, 154 `keys/`, 275
`request/` and 80 `snapshots/` vectors, with the five frozen `warded/0.7`
agreement objects of `continuity/warded-0.7/` that continuity vectors carry
forward ("Continuity fixtures"). The 523 `agreement/`, 245 `negotiation/`
and 229 `request/` vectors of M5 (`warded/0.7`) are re-minted under
`warded/0.8`, and the M6 continuity vectors (ADR-0011), the M6 witness
vectors (ADR-0012), the M6 key snapshot vectors (ADR-0013) and the M6
integration vectors, which combine these three parts, are added. This file
states the coverage required under `warded/0.8`.

Under `warded/0.8` every `agreement/`, `negotiation/` and `request/`
vector is **re-minted**: every `spec` value `"warded/0.7"` becomes
`"warded/0.8"`, so every identifier and signature changes, while the rule
each vector exercises and its expected verdict and error code stay the
same (RFC-0004 §14.1, RFC-0005 §21.1, RFC-0007 §16: no outcome changes
for existing inputs). No re-minted vector keeps the value `"warded/0.7"`,
so the continuity set of RFC-0004 §4.1 changes no existing outcome: only
the new vectors listed below carry it. Two keys are added to result
objects (RFC-0002 §7.5): `key_freshness`, to those of RFC-0004 and
RFC-0007, and so to the `result` of each RFC-0005 candidate, and
`key_snapshots`, to these and to the result object of RFC-0005 itself; that
of `VerifyKeyEvents` does not change. Key events carry no
`spec` member (RFC-0002 §5.8): inceptions, the `did:warded` identifiers
derived from them and every key event that seals nothing re-minted do not
change, nor do the `key_basis` values. A seal, however, covers one
version's payload, `spec` included (RFC-0002 §5.5, §5.8), so a rotation
that seals a re-minted statement changes (below). When the vectors are
re-minted, the re-minted expected results MUST be diffed against the
`warded/0.7` ones rule by rule (a one-time check against the `warded/0.7`
vectors that the re-minted ones replace): the only intended differences
are:

- the `spec` value and the identifiers and signatures derived from it,
  including the identifiers that descriptions quote (for example the
  fixed `delegation_id` and `request_id` vectors);
- `key_freshness`: every expected result of an `agreement/` or `request/`
  vector and every candidate `result` of a `negotiation/` vector gains
  the key, `null` where `identities` is `null` and `[]` everywhere else.
  No re-minted vector holds a witnessed key event or a
  `witness_checkpoints` member, so no re-minted vector judges a witnessed
  identity;
- `key_snapshots`: every expected result of an `agreement/`, `negotiation/`
  or `request/` vector and every candidate `result` of a `negotiation/`
  vector gains the key, `null` where `identities` is `null` and `[]`
  everywhere else: no re-minted vector supplies a key snapshot. The
  `agreement` summary of a `request/` vector gains the key too, `null` where
  the embedded run is absent or halted and `[]` everywhere else. No other
  result key changes. In particular the expected result of a vector whose
  actors are all `did:key`s is that of its `warded/0.7` twin plus these two
  keys;
- sealed statements: in the thirteen vectors whose key events carry seals,
  `agreement/399-kel-fixed-seal-consent`,
  `agreement/412-kel-fork-declaration-sealed`,
  `agreement/419-kel-overlap-fork-before-sealed`,
  `agreement/423-kel-revoking-status-sealed`,
  `agreement/424-kel-declared-key-revokes-own`,
  `agreement/428-kel-fixed-seals-delegation-status`,
  `agreement/485-kel-added-rotation-revokes`,
  `negotiation/206-kel-fixed-seal-event`,
  `negotiation/207-kel-unestablished-invite`,
  `request/160-warded-owner-compromised-sealed`,
  `request/227-warded-owner-revoking-status-sealed`,
  `request/228-warded-owner-revoking-status-unsealed` and
  `request/229-warded-owner-declared-status-own-leaf`, each rotation that
  lists the seal of a re-minted statement is rebuilt with the new seal
  (same keys, nonces and other members). Its `event_id` and signatures,
  the `prev`, `event_id` and signatures of every later rotation chained
  to it, every `identities[].tip` that names one of them (in
  `agreement/399`, `419` and `428`, `negotiation/206` and `207`, and
  `request/160` and `228`), and the seal digests and payloads quoted in
  the descriptions change; the inception, the `did:warded` identifier,
  every other field of `identities`, `key_basis`, the verdict and the
  error code do not;
- order: arrays that a schema requires to be strictly ascending and that
  hold identifiers (`prev` of negotiation events, `seals`, `depends_on`,
  `resolves.versions`, `resolves.instruments`, the `versions` of a
  conflict declaration) are re-sorted, and a vector that breaks such an
  order on purpose is rebuilt so that it still breaks it at the same
  step; arrays of a result that are sorted by such identifiers (for
  example the candidates of a negotiation result) may change order;
- first codes: RFC-0005 step V9 notes in ascending `event_id` order with
  codes that can differ, so for every `negotiation/` vector with V9 notes
  of more than one code the generator checks that the re-minted `error`
  is unchanged, and otherwise rebuilds the vector with other values for
  its free members (for example nonces) until it is. Under `warded/0.8`
  a plain re-mint turns the first code of
  `negotiation/215-kel-v9-two-codes` and of its twin
  `216-twin-kel-v9-two-codes` from `E_KEY_COMPROMISED` into
  `E_KEY_UNKNOWN`, so the generator now chooses the genesis nonce of the
  M2b negotiation scenario (the one with `alice-w`) such that `alice-w`'s
  join sorts before her invite. This changes the `negotiation_id`, and the
  identifiers derived from it, of the 35 `negotiation/` vectors built on
  that genesis (among `203` to `240`), and nothing else;
- the vectors that used `"warded/0.8"` as an unsupported `spec` value use
  `"warded/0.9"`, with the same outcome: the B1 halts
  `agreement/088-unsupported-spec`,
  `negotiation/020-unsupported-spec-warded-0-8` (renamed
  `020-unsupported-spec-warded-0-9`) and
  `negotiation/235-kel-halt-with-key-events` (a negotiation bundle
  carrying key events), the QB1 halt `request/071-bundle-spec-0-8`
  (renamed `071-bundle-spec-0-9`), the Q1 vector
  `request/025-schema-spec-0-8` (renamed `025-schema-spec-0-9`), the QA
  vector `request/147-bound-embedded-spec-0-8` (renamed
  `147-bound-embedded-spec-0-9`), the detection-order vectors
  `agreement/022-p1-before-spec` and `request/215-p1-before-spec` (P1
  before B1 and before QB1), the poisoned candidate
  `negotiation/083-rejected-bundle-spec-poisoned` (inner halt at B1) and
  the depth vectors `negotiation/033-embedded-depth-31` and
  `request/213-limit-agreement-depth-32`;
- values below the continuity set: every vector that carries
  `"warded/0.1"` to `"warded/0.6"` on purpose keeps the value and its
  outcome, since those values are not in the continuity set (RFC-0004
  §4.1). The bundles that carry such a value throughout,
  `agreement/300-dlg-warded-0-1-bundle`, `301`, `302`, `306`, `387` and
  `486-dlg-warded-0-6-bundle`, are byte for byte their `warded/0.7`
  counterparts, as is `agreement/089-unsupported-spec-only-member`
  (`{"spec":"warded/1.0"}`). The descriptions of
  `agreement/324-lineage-element-spec-0-4`, `390` and `489` give the
  continuity set as the reason for `E_SCHEMA` instead of ADR-0008 D4, and
  those that called `warded/0.6` "the previous version"
  (`agreement/487`, `488`, `negotiation/241`, `244`, `request/072`) call
  it an earlier version;
- section numbers quoted in descriptions follow the renumbering of
  RFC-0004 §14 and RFC-0005 §21 (a new §14.1 and §21.1): a reference to
  the history of an earlier bump moves up by one (for example
  `agreement/324` cites §14.4 instead of §14.3), while a reference to the
  B1 halt of every earlier version keeps §14.1 or §21.1; and that of
  RFC-0003 step C15, whose new sub-step C15.2 (key state) makes the
  freshness of the links C15.3: `agreement/223`, `224` and `225` cite
  C15.3 instead of C15.2;
- descriptions that quote a value computed from a re-minted signature:
  `agreement/160-mixed-order-key-k-not-multiple-of-8` and
  `agreement/161-sig-r-plus-t8` quote `k mod 8`, now 3 and 6 (4 and 7
  under `warded/0.7`), still not 0, as their rule requires.

The `canonical/` and `keys/` vectors are not re-minted: canonical vectors
carry no `spec` semantics, and key event logs have no `spec` member (the
`keys/` vectors whose log or key event carries a `spec` member, which is
`E_SCHEMA` whatever its value, keep the value `"warded/0.6"`). Key
snapshots have none either, so the `snapshots/` vectors will not be
re-minted by a later version. The fixtures of `continuity/` are never
re-minted (RFC-0004 §4.1.1 S5).

**`keys/` outputs are monotone across protocol versions** (RFC-0002
§5.8): a later version may decide what an earlier one noted, never the
reverse. The 117 `keys/` vectors of M2b are byte for byte those of
`warded/0.7`, expected results included, and stay so. Of the 37 vectors
that M6 adds, 36 hold key events of the witnessed type (RFC-0002 §5.10), a
type that verifiers of `warded/0.6` and `warded/0.7` do not define and note
`E_UNSUPPORTED_KEY_EVENT`: `warded/0.8` decides them, except
`149-witnessed-reserved-type-beside`, which also holds an element of a type
that is still reserved and stays `E_UNSUPPORTED_KEY_EVENT`. The other one,
`124-witnessed-schema-plain-type`, is a plain key event with a `witnesses`
member: `E_SCHEMA` in every version. The corpus is
therefore run by verifiers of the current protocol version only; a
verifier of an earlier version reproduces the vectors that its own
release carries. `snapshots/` outputs are frozen in the same way: the
outcome of `CheckKeySnapshot` never changes for any input, and that of
`SnapshotKeyEvents` may change only for a log that holds an element of a
type that `warded/0.8` does not define.

As at every bump, the coverage lists below name the previous protocol
version, now `warded/0.7`, where they need an older `spec` value for a
bundle, a statement or an event, and the generator adds those vectors
beside the existing ones for `warded/0.3` to `warded/0.6`. An agreement
object labelled `"warded/0.7"` is in the continuity set where it is a
lineage element or is read by RFC-0005 `Structure`: there, for the rule
that an earlier value fails A1, the lists keep `warded/0.6`, the newest
value below the set, and "Required coverage for M6 continuity" covers
the set. The previous re-mint, under `warded/0.7` (M5), and its intended
differences from `warded/0.6` are recorded in RFC-0004 §14.2 and
RFC-0005 §21.2 (and listed in this file as it stood under `warded/0.7`);
the one before it, under `warded/0.6` (M2b), in RFC-0004 §14.3 and
RFC-0005 §21.3; the one before that, under `warded/0.5` (M4), in
RFC-0004 §14.4 and RFC-0005 §21.4.

The M4 vectors are listed in "Required coverage for M4", the M2b vectors,
including the `keys/` category, in "Required coverage for M2b", the M5
vectors, including the `request/` category, in "Required coverage for M5",
the M6 continuity vectors in "Required coverage for M6 continuity", over
the fixtures of "Continuity fixtures", the M6 witness vectors in "Required
coverage for M6 witnesses", the M6 key snapshot vectors, including the
`snapshots/` category, in "Required coverage for M6 key snapshots", and the
M6 integration vectors in "Required coverage for M6 integration".

Every conforming implementation MUST reproduce every expected result below
**exactly**. CI runs the Go and TypeScript implementations over all vectors
and fails on any difference.

## Layout

```
testvectors/
├── index.json                 list of every vector (generated)
├── keys.json                  public test identities (generated)
├── canonical/<id>/            canonicalization vectors
│   ├── input.json             raw input bytes (may be deliberately invalid)
│   ├── output.json            expected canonical bytes (only when no error)
│   └── vector.json            descriptor
├── agreement/<id>/            verification vectors
│   ├── bundle.json            raw bundle bytes (may be deliberately invalid)
│   ├── log-<n>.json           supplied key event logs (M6; only with key_history)
│   ├── snapshot-<n>.json      supplied key snapshots (M6; only with key_history)
│   └── vector.json            descriptor
├── negotiation/<id>/          negotiation vectors (M3); supplied files as above
│   ├── negotiation.json       raw negotiation bundle bytes (may be deliberately invalid)
│   └── vector.json            descriptor
├── keys/<id>/                 key event log vectors (M2b)
│   ├── key-event-log.json     raw key event log bytes (may be deliberately invalid)
│   └── vector.json            descriptor
├── request/<id>/              resource request vectors (M5); supplied files as above
│   ├── request-bundle.json    raw request bundle bytes (may be deliberately invalid)
│   └── vector.json            descriptor
├── snapshots/<id>/            key snapshot vectors (M6)
│   ├── key-snapshot.json      raw key snapshot bytes (entry "check-snapshot")
│   ├── key-event-log.json     raw key event log bytes (entry "snapshot")
│   ├── base-snapshot.json     raw bytes of the base, if there is one (entry "snapshot")
│   ├── expected-snapshot.json exact bytes of the key snapshot made (entry "snapshot")
│   └── vector.json            descriptor
└── continuity/warded-0.7/     frozen warded/0.7 agreement objects (M6; read, never generated)
    ├── manifest.json          the fixtures, their digests, identifiers and sources
    ├── F1-agreement.json      canonical bytes of fixture F1 (likewise F2 to F5)
    └── F3-key-events.json     the key events that the actors of F3 need
```

The file `keys.json` (public test identities, "Test identities" below) is
unrelated to the `keys/` category of key event log vectors; neither is
renamed.

M2 adds **no new category and no new file**. Delegated consents,
delegations and revocation statuses are members of the bundle (RFC-0004
§7), so every M2 vector is an `agreement/` vector; only the `expected`
result object changes (below). There is no `authority/` category in M2
(standalone authority checks are deferred, ADR-0005; resource delegations
are used through requests, M5 below).

M3 adds the `negotiation/` category: a negotiation bundle (RFC-0005 §7) is
verified by its own entry point, `VerifyNegotiation`, and has its own
result object (RFC-0005 §11.3). The RFC-0004 bundles it embeds are verified
by the unchanged RFC-0004 algorithm.

M2b adds the `keys/` category: a key event log (RFC-0002 §8) is verified
by its own entry point, `VerifyKeyEvents`, which takes no verification
time and has its own result object. Key events carried in a bundle are
members of that bundle (`key_events`, RFC-0004 §7, RFC-0005 §7.1), so
every other M2b vector is an `agreement/` or a `negotiation/` vector.

M5 adds the `request/` category: a request bundle (RFC-0007 §5) is
verified by its own entry point, `VerifyRequest`, at a verification time,
and has its own result object (RFC-0007 §9.2). A resource delegation is a
delegation (RFC-0003 §4.1): in agreement and negotiation bundles it is a
member like any other, so the M5 vectors on the kind rule are
`agreement/` vectors.

M6 continuity adds **no new category**: its vectors are `agreement/`,
`negotiation/` and `request/` vectors, and no result object gains a key.
It adds the `continuity/` directory, which holds no vectors but the
frozen agreement objects that continuity vectors carry forward (RFC-0004
§4.1.1 S5, "Continuity fixtures").

M6 witnesses add **no new category, no new file and no new entry point**.
A witnessed key event is a key event (RFC-0002 §5.10), so logs that hold
one are `keys/` vectors. Witness checkpoints (RFC-0002 §5.11) are members
of the bundle that is verified, `witness_checkpoints` beside `key_events`
in an RFC-0004 bundle and in an RFC-0007 request bundle, so every other
vector is an `agreement/`, a `request/` or, through an embedded bundle, a
`negotiation/` vector. The result objects of RFC-0004 and RFC-0007 gain
the key `key_freshness` (below).

M6 key snapshots add the `snapshots/` category: a key snapshot (RFC-0002
§5.12) is checked by `CheckKeySnapshot` and made by `SnapshotKeyEvents`
(RFC-0002 §8.1, §8.2), two entry points that take no verification time,
each with its own result object. The three entry points that verify a
bundle take one more input, the supplied key history (RFC-0002 §6.6): an
`agreement/`, `negotiation/` or `request/` vector may therefore have key
event logs and key snapshots beside its bundle, and may expect a usage
error instead of a result ("Supplied key history"). Their three result
objects gain the key `key_snapshots` (below). Neither a key snapshot nor a
key history is ever part of a bundle.

M6 integration adds **no new category, no new file and no new result key**:
its vectors are `agreement/`, `negotiation/` and `request/` vectors, most of
them with a supplied key history.

`<id>` is `NNN-short-name`. Inputs are stored as raw files, byte for byte;
tools MUST read them as bytes, never as text with newline or encoding
conversion. (`.gitattributes` marks the directory `-text`.)

## `index.json`

```json
{
  "spec": "warded/0.8",
  "canonical": ["canonical/001-key-order", "..."],
  "agreement": ["agreement/001-valid-two-party", "..."],
  "negotiation": ["negotiation/001-mvp-resolved-self-signed", "..."],
  "keys": ["keys/001-inception", "..."],
  "request": ["request/001-valid-send", "..."],
  "snapshots": ["snapshots/001-inception-only", "..."],
  "continuity": ["continuity/warded-0.7"]
}
```

`continuity` (M6) lists the directories of frozen fixtures, one for each
earlier value of the continuity set, not vectors: a runner that iterates
over the categories MUST NOT take `continuity` or `spec` for one. Each
later protocol version appends the directory of the value that it
supersedes and removes none ("Continuity fixtures").

## Canonical vector descriptor

```json
{
  "id": "007-duplicate-key",
  "description": "Duplicate member names are rejected.",
  "category": "invalid",
  "expected_error": "E_DUPLICATE_KEY"
}
```

- `category`: `valid` | `invalid` | `adversarial`.
- `expected_error`: `null` when the input is valid; then `output.json` holds
  the exact expected canonical bytes. Otherwise the RFC-0006 error code.

A runner canonicalizes `input.json` and compares either the output bytes or
the error code.

## Agreement vector descriptor

```json
{
  "id": "004-consent-for-other-version",
  "description": "Bob's consent names the version_id of a different agreement.",
  "category": "adversarial",
  "invariants": ["NEG-009", "AN-006"],
  "verification_time": "2026-12-08T12:00:00Z",
  "expected": {
    "verdict": "INVALID",
    "error": "E_WRONG_AGREEMENT",
    "agreement_id": null,
    "version_id": null,
    "lineage": null,
    "depends_on": null,
    "state": null,
    "missing_consents": null,
    "window": null,
    "key_revocation": "unsupported",
    "identities": null,
    "key_basis": null,
    "key_freshness": null,
    "key_snapshots": null,
    "delegation_revocation": null,
    "authority": null,
    "dependency_check": "unsupported",
    "supersession": "unchecked"
  }
}
```

- `category`: `valid` | `invalid` | `indeterminate` | `adversarial`, or
  `usage` (M6) for a vector that expects a usage error instead of a result
  ("Supplied key history").
- `invariants`: handoff invariant IDs the vector exercises (may be empty).
- `verification_time`: REQUIRED, a valid `timestamp`. A runner MUST treat a
  descriptor with an invalid `verification_time` as a malformed vector, not
  as a verification result.
- `expected`: the exact result object of RFC-0004 §9.3, without `detail`:
  exactly the keys `verdict`, `error`, `agreement_id`, `version_id`,
  `lineage`, `depends_on`, `state`, `missing_consents`, `window`,
  `key_revocation`, `identities`, `key_basis`, `key_freshness`,
  `key_snapshots`, `delegation_revocation`, `authority`, `dependency_check`
  and `supersession`; each `identities`, `key_basis` and `key_freshness`
  element has exactly the keys of RFC-0002 §7.5. The `warded/0.1` key
  `revocation` no longer exists. `expected` itself is absent if and only if
  `expected_usage_error` is present.
- `key_freshness` (M6): `null` exactly when `identities` is `null`;
  otherwise one entry, with exactly the keys `identity`, `freshness` and
  `witnessed_at`, for each element of `identities` that is witnessed (its
  `Witnesses(X)`, RFC-0002 §6.4, is not none), in the order of
  `identities`, and `[]` when none is. `freshness` is `"fresh"`,
  `"stale"` or `"conflict"`; `witnessed_at` is a timestamp for `"fresh"`
  and `null` otherwise. The entry is `KeyFresh(X, verification_time)`
  (RFC-0002 §7.6), computed for every such identity whether or not a step
  needed it.
- `key_snapshots` (M6): `null` exactly when `identities` is `null`;
  otherwise the `snapshot_id` (RFC-0002 §5.12) of each supplied key
  snapshot whose `identity` has an element in `identities`, in byte order,
  and `[]` when there is none, as in every vector that supplies no key
  snapshot.
- `key_history` and `expected_usage_error` (M6): present only on a vector
  that supplies a key history ("Supplied key history").
- `fixture` (M6): present only on a continuity vector whose bundle
  carries the exact bytes of a frozen fixture as a lineage element and
  whose expected result carries that fixture's `agreement_id`; absent
  otherwise. Its value is `"<directory>/<name>"`, for example
  `"continuity/warded-0.7/F1"`, naming a fixture of that directory's
  `manifest.json`. `expected.agreement_id` is then the `agreement_id`
  recorded for the fixture under the earlier version (the cross-version
  identity check of "Continuity fixtures"). `fixture` is not part of the
  result object: a runner that compares results ignores it.

A runner verifies `bundle.json` at `verification_time`, with the supplied
key history if the descriptor has `key_history`, and compares every field
of `expected` exactly (parsed JSON; arrays in order, including the order of
`authority` entries, `chain` and `status_times`, and the order of
`identities`, their `compromised` lists, `key_basis`, `key_freshness` and
`key_snapshots`). A result with a missing or extra key (other than
`detail`) is a failure.

Example `expected` for a VALID bundle where Alice consented through a
one-link chain to Agent A and Bob signed himself:

```json
{
  "verdict": "VALID",
  "error": null,
  "agreement_id": "sha256:…",
  "version_id": "sha256:…",
  "lineage": [],
  "depends_on": [],
  "state": "ACCEPTED",
  "missing_consents": [],
  "window": "WITHIN_VALIDITY",
  "key_revocation": "unsupported",
  "identities": [],
  "key_basis": [],
  "key_freshness": [],
  "key_snapshots": [],
  "delegation_revocation": "fresh",
  "authority": [
    { "participant": "did:key:…alice", "signer": "did:key:…agent-a",
      "chain": ["sha256:…"], "status_times": ["2026-12-08T09:00:00Z"] }
  ],
  "dependency_check": "unsupported",
  "supersession": "unchecked"
}
```

The members on identities of a VALID bundle whose two participants,
`alice-x` and `bob-x`, are witnessed and self-sign ("Required coverage for
M6 witnesses"):

```json
{
  "key_revocation": "fresh",
  "identities": [
    { "identity": "did:warded:…", "tip": "sha256:…", "sequence": 0,
      "terminal": false, "fork": null, "compromised": [] },
    { "identity": "did:warded:…", "tip": "sha256:…", "sequence": 0,
      "terminal": false, "fork": null, "compromised": [] }
  ],
  "key_basis": [],
  "key_freshness": [
    { "identity": "did:warded:…", "freshness": "fresh", "witnessed_at": "2026-12-08T11:00:00Z" },
    { "identity": "did:warded:…", "freshness": "fresh", "witnessed_at": "2026-12-08T11:00:00Z" }
  ],
  "key_snapshots": []
}
```

## Required coverage (normative)

The vector set MUST contain at least the following. Unless stated
otherwise, each agreement vector is an otherwise valid bundle with one
change.

Canonicalization (`canonical/`):

- valid: key ordering by UTF-16 code units, including a supplementary-plane
  name versus a U+E000–U+FFFF name; nested objects and arrays; every escape
  form of §3 (`\b \t \n \f \r`, `\u00XX` lowercase, `\"`, `\\`); U+007F,
  U+2028, U+2029 and `/` left raw; escaped input (`\u00e9`, `\/`) re-emitted
  raw; no normalization (U+00E9 versus U+0065 U+0301 as distinct keys);
  safe-integer bounds; whitespace stripped; idempotence on canonical input.
- invalid, one per rule of RFC-0006 §2: `E_SIZE` (1,048,577 bytes);
  `E_UTF8` (overlong, encoded surrogate, truncated sequence, > U+10FFFF);
  `E_JSON` (BOM, trailing content, raw control character, bad escape,
  missing comma); `E_STRING` (lone high and lone low surrogate escapes,
  escaped and raw noncharacters U+FFFE and U+FDD0, U+1FFFF); `E_NUMBER` and
  `E_JSON` for every example of RFC-0006 §2.2; `E_DUPLICATE_KEY` (including
  a duplicate revealed only after escape decoding); `E_DEPTH` (depth 33,
  and depth 32 accepted).
- detection order: every example of RFC-0006 §2.1 "Detection points".

Agreement (`agreement/`):

- valid: 2 participants; the 4-actor MVP cast; consents in a different order
  than participants; with and without `intent`, `validity`, `origin`,
  `commitments`; each `window` value.
- one vector per error code of RFC-0004 §11, and for `E_SCHEMA` at least:
  unknown member, missing member, wrong `type`, `spec` `"warded/0.1"`
  inside the agreement or a consent of a `warded/0.8` bundle, `null` value,
  `version: 0`, `version: 33`, `version: 2` without `base`, `version: 1`
  with `base`, `consent.rule` `"Unanimous"`, empty `validity`, duplicate commitment id, nonce decoding
  to 15 and to 65 bytes, invalid timestamp (`2026-02-29`, `24:00:00`,
  offset), trailing `\n` in a role, an alg, a timestamp, a hashref, a commitment
  id; a did:key of 55, 57 and 100,000 characters; a did:key with a
  non-Ed25519 multicodec; a non-canonical base58 did:key; a consents array of
  33 elements; a non-object consent element.
- indeterminate: bundle `spec` `"warded/0.9"` with arbitrary content; a
  well-formed `warded/0.1` bundle (an M1 bundle, including its `warded/0.1`
  agreement and consents) → halt `E_UNSUPPORTED_SPEC`;
  `version: 2` with a valid `base` and validity but no `lineage` → halt
  `E_LINEAGE_MISSING` (`version_id` set, `agreement_id: null`; this
  replaces the `warded/0.4` `E_UNSUPPORTED_VERSION` vector); `version: 2`
  with `base`, no `lineage` and `not_before ≥ not_after` (→ INVALID
  `E_VALIDITY`, A5 precedes A7); `consent.rule` `"majority"`; one consent with `alg: "X"` (and the same participant then
  missing); a missing consent; zero consents.
- adversarial: consent for another agreement; consent for another version
  (one byte changed in `title`); valid consent replayed from another
  agreement; consent signed by Mallory naming Bob (`E_SIGNER_MISMATCH`);
  Mallory not a participant; role mismatch; duplicate consent (an unsigned
  copy after a valid one); a payload modified after signing; signature over
  non-canonical bytes of the payload; signature with the wrong domain tag;
  an `E_UNSUPPORTED_ALG` consent followed by an INVALID one (→ INVALID).

Signature edge cases (`agreement/`, each an otherwise valid bundle with
one consent signature or participant key replaced):

- `S = L`, and `S = S_valid + L` → `E_SIGNATURE_ENCODING`;
- `R` with y ≥ p (y = p, y = p + 1 with sign bit, y = 2^255 − 1) →
  `E_SIGNATURE_ENCODING`;
- `R` equal to each of the 10 encodings of RFC-0006 §6.5 →
  `E_SIGNATURE_ENCODING`;
- participant key equal to each of the 10 encodings of RFC-0006 §6.5, and a
  non-canonical key (y ≥ p) → `E_KEY`;
- participant key canonical but not a curve point → `E_SIGNATURE`;
- signature value with 85 and 87 characters, with padding `=`, with
  non-zero unused trailing bits → `E_SCHEMA` or `E_SIGNATURE_ENCODING` as
  RFC-0004 C1/C8 assign;
- a mixed-order participant key `A = [a]B + T8`, with a signature whose
  `k ≡ 0 (mod 8)` → VALID (both equations accept);
- the same key with `k ≢ 0 (mod 8)` → `E_SIGNATURE` (cofactored verifiers
  accept it, cofactorless reject it);
- `R' = [r]B + T8` with `S = r + k'·a` recomputed for `k' = H(R'||A||M)`,
  `k' ≢ 0 (mod 8)` → `E_SIGNATURE` (cofactored verifiers accept it,
  cofactorless reject it); and, separately, `R' = R + T8` with `S` left
  unchanged → `E_SIGNATURE` (rejected by both equations; a malleability
  check, not a discriminator).

Each descriptor's `description` names the spec rule it exercises.

## Required coverage for M2 (normative)

Every M1 vector above is regenerated under the current value `warded/0.8`
(all `spec` values `"warded/0.8"`, result objects with the M2, M4, M2b and
M6 keys). In addition, the vector set MUST contain at least the following
agreement vectors. Unless stated otherwise, each is an otherwise valid
bundle whose consent for `alice` is delegated to `agent-a` by a one-link
chain (`check=status`, with a fresh status; since `warded/0.3` every link
of a principal's chain carries `counterparties` listing the other
participant, `bob` for `alice` and `alice` for `bob`, unless a vector
states otherwise), with one change; `agent-a` and `agent-b` are never
participants except where stated. Each item is one vector unless it lists
several.

Valid baselines:

- one-link chain, `check=status`, fresh → VALID,
  `delegation_revocation: "fresh"`, one `authority` entry;
- one-link chain, `check=none` → VALID, `"unchecked"`, `status_times`
  `[null]`;
- two-link chain `alice → agent-a → agent-b` with `agent-b` signing,
  mixed `check=status` root and `check=none` leaf → VALID, `"unchecked"`;
- two delegated consents (two participants) placed in the bundle in the
  reverse of `participants` order → `authority` ordered by `participants`;
- unused but valid delegation and unused valid status alongside only
  self-signed consents → VALID, `delegation_revocation: "none"`,
  `authority: []`;
- `delegations` and `revocations` present as `[]`, and both absent →
  **two vectors** whose bundles differ in bytes (members `[]` versus members
  absent, only self-signed consents) and whose `expected` objects are
  identical: VALID, `delegation_revocation: "none"`, `authority: []`;
- status with several fresh statuses for one link → `status_times` is
  the greatest `issued_at`;
- **fixed delegation id**: a vector whose description quotes the
  complete delegation payload and its `delegation_id`, and whose
  `expected.authority[0].chain[0]` is that id. Any change to
  `warded/v1/delegation-id` hashing or canonicalization breaks it.

Integer time arithmetic (RFC-0006 §4.2, RFC-0003 §9):

- status `issued_at == at - max_age` → fresh (VALID);
- status `issued_at` one second earlier → `E_REVOCATION_STALE`;
- status `issued_at == at` → fresh (VALID);
- status `issued_at == at + 1s` → not fresh, `E_REVOCATION_STALE`;
- year 0001: `at` and windows near `0001-01-01T00:00:00Z` such that
  `secs(at) - max_age` is negative → fresh (VALID);
- year 9999: `at`, windows and `issued_at` in year 9999 → VALID;
- `max_age` 60 and `max_age` 31536000, each at its exact boundary;
- `max_age` 59 and 31536001 → `E_SCHEMA`;
- `check=none` windows spanning 2028-02-29 (leap day) and spanning
  2100-02-28/03-01 (2100 is not a leap year), each of exactly 86400 s →
  VALID and of 86401 s → `E_VALIDITY`.

Validity bounds (C15, D3):

- `at == leaf.not_before` → VALID; one second earlier →
  `E_AUTHORITY_NOT_YET_VALID`;
- `at == leaf.not_after` → `E_AUTHORITY_EXPIRED`;
- `check=none` with a window of exactly 86400 s → VALID; 86401 s →
  `E_VALIDITY`;
- delegation `not_before == not_after` → `E_VALIDITY`.

Chain length (C10):

- 8 links, all present → VALID;
- 9 links, all present → `E_AUTHORITY_CHAIN`;
- 9 links with the top (root) one missing from the bundle →
  `E_AUTHORITY_CHAIN` (not `E_AUTHORITY_MISSING`).

Ordering conflicts (first code is deterministic):

- missing link plus a bad consent signature → `E_SIGNATURE`;
- a leaf that amplifies its parent (both present) while the parent's
  own parent is missing from the bundle → `E_AUTHORITY_MISSING` (C10 stops
  before C12);
- revoked link that is also expired at `at` → `E_REVOKED`;
- stale link plus a revoked link → `E_REVOKED`;
- two consents failing differently (one `E_SCOPE`, one
  `E_AMPLIFICATION`), in both array orders → the code of the first in
  array order;
- same INVALID bundle verified at two different `verification_time`
  values → identical results (INVALID never depends on `at`).

Revocation and freshness (RFC-0003 §8–§9):

- root link revoked by its issuer → `E_REVOKED`; and the same with the
  revoking status listed before or after an older status that lists the
  link as active (order-independent);
- intermediate link revoked by its own issuer → `E_REVOKED`;
- link id listed in `revoked` by a status from **another** issuer →
  no effect (VALID);
- the R1 attack: a later status from the issuer omits a revoked id from
  both lists, and no status listing it as revoked is in the bundle; the link
  is not in any fresh `active` list → `E_REVOCATION_STALE`;
- the same id in `active` and `revoked` of one status → `E_SCHEMA`;
- two statuses with the same payload (one with members in another
  order) → `E_DUPLICATE_REVOCATION`;
- two delegations with the same payload → `E_DUPLICATE_DELEGATION`;
- an unused status with `alg: "X"` (alongside the baseline's fresh
  status, so the consent counts) → exactly:
  `{"verdict":"INDETERMINATE","error":"E_UNSUPPORTED_ALG","agreement_id":<set>,"version_id":<set>,"lineage":[],"depends_on":[],"state":"ACCEPTED","missing_consents":[],"window":null,"key_revocation":"unsupported","identities":[],"key_basis":[],"key_freshness":[],"key_snapshots":[],"delegation_revocation":"fresh","authority":[<the baseline entry>],"dependency_check":"unsupported","supersession":"unchecked"}`
  with `agreement_id` and `version_id` set to the baseline's identifiers
  (RFC-0004 §8.8, §9.3);
- a delegation with `alg: "X"` used by the consent → INDETERMINATE
  `E_UNSUPPORTED_ALG`, `state: "PROPOSED"`, `missing_consents: [alice]`,
  `window: null`, `delegation_revocation: "none"`, `authority: []`, and no
  other note from that consent (the first note is still
  `E_UNSUPPORTED_ALG`, from D6);
- a status with `alg: "X"` from the link's issuer that lists the link in
  `revoked` (alongside the baseline's fresh status) → it is ignored; the
  consent still counts; exactly the same `expected` object as the unused
  status with `alg: "X"` above (INDETERMINATE `E_UNSUPPORTED_ALG`, not
  `E_REVOKED`; `state: "ACCEPTED"`, `missing_consents: []`,
  `window: null`, `delegation_revocation: "fresh"`, one `authority` entry);
- a usable status from `alice` whose `active` has exactly 256 unique
  ids including the link id, and whose `revoked` has exactly 256 unique ids
  disjoint from `active` and containing no id of the chain → VALID (one
  vector); the same status with 257 `active` ids → `E_SCHEMA`; with 257
  `revoked` ids → `E_SCHEMA` (two vectors);
- **issuer match for `active`** (§9 condition 1): the baseline's
  `alice` status is replaced by a usable status from `agent-a` (the
  delegate) listing the root link in `active`, with `issued_at == at` →
  `E_REVOCATION_STALE`; the same with the status issued by `charlie` (a
  third party) → `E_REVOCATION_STALE`;
- **issuer match for a non-root link**: chain `alice → agent-a →
  agent-b`, both links `check=status`; one usable status from `alice`
  listing **both** link ids in `active`, and no status from `agent-a` →
  `E_REVOCATION_STALE` (the leaf is issued by `agent-a`, so `alice`'s status
  does not make it fresh);
- **freshness of every link, not only the leaf** (C15.3):
  (a) chain `alice → agent-a → agent-b`, root `check=status` whose only
  `alice` status is older than `max_age`, leaf `check=none` inside its
  window → `E_REVOCATION_STALE`; (b) the same with a `check=status` leaf
  that has a fresh `agent-a` status → `E_REVOCATION_STALE`; (c) a 3-link
  chain `alice → agent-a → agent-b → agent-a` with every link
  `check=status`, root and leaf fresh, and the intermediate link
  (issued by `agent-a`) stale → `E_REVOCATION_STALE` (three vectors);
- **revoked `check=none` links** (C14 applies whatever `check`): a
  one-link chain whose root has `check=none` and a usable `alice` status
  lists it in `revoked` → `E_REVOKED`; chain `alice → agent-a → agent-b`
  with a `check=status` fresh root and a `check=none` leaf that a usable
  `agent-a` status lists in `revoked` → `E_REVOKED` (two vectors).

Signers and keys:

- consent with `authority` signed under a small-order key (one of the
  RFC-0006 §6.5 encodings) and no delegation naming that key in the bundle
  → `E_KEY` at C6, before any signature operation or chain resolution (a
  delegation naming it as audience would fail earlier, at D2);
- `authority` present with `signature.key == participant` →
  `E_SIGNER_MISMATCH`;
- delegation with `issuer == audience` → `E_SCHEMA`;
- delegation issuer key and audience key each in the rejected-encodings
  list → `E_KEY` (D2); status issuer likewise → `E_KEY` (S2);
- delegation and status with `signature.key != issuer` →
  `E_SIGNER_MISMATCH` (D5, S4);
- delegation and status signature encoding and verification failures,
  including a signature with the wrong domain tag (for example a
  delegation signed with `warded/v1/consent`) → `E_SIGNATURE_ENCODING` /
  `E_SIGNATURE` (D7, D8, S6, S7).

Shape and attenuation (C11, C12):

- root issuer is not the participant → `E_AUTHORITY_CHAIN`;
- a link whose issuer is not its parent's audience →
  `E_AUTHORITY_CHAIN`;
- leaf audience is not the consent signer → `E_AUTHORITY_CHAIN`;
- one vector per attenuation rule → `E_AMPLIFICATION`: child action not
  in parent; child role not in parent; child without `agreements` under a
  parent with it; child `agreements` not a subset; same two for
  `counterparties`; child without `commitments: "none"` under a parent
  with it; parent `delegate: 0` with a child; child `delegate` not smaller;
  child `not_before` earlier; child `not_after` later.

Caveats and scope (C13):

- `agreement.consent` missing from the leaf `actions` (for example
  only `agreement`) → `E_SCOPE`;
- consent role not in leaf `roles` → `E_SCOPE`;
- the agreement's `version_id` (equal to its `agreement_id` for a
  version 1) not in leaf `agreements` → `E_SCOPE`;
- a `counterparties` violation (a participant other than the principal
  is not listed) → `E_SCOPE`;
- a `commitments: "none"` violation (a commitment `by` the principal) →
  `E_SCOPE`;
- self-dealing agent: the leaf audience is a participant → `E_SCOPE`;
  and an intermediate audience is a participant → `E_SCOPE`;
- dual agency, documenting that the participant-audience rule compares
  keys only (RFC-0003 §7.7, §12): `alice` and `bob` each delegate to
  `agent-a` (not a participant), and `agent-a` signs both delegated
  consents → VALID with two `authority` entries, both with signer
  `agent-a`, ordered as `participants`;
- empty `roles` (and empty `actions`, `agreements`, `counterparties`)
  → `E_SCHEMA`;
- an action with a trailing `\n`, an uppercase letter, and `agreement.*`
  → `E_SCHEMA`.

Schema (D1, S1, B2, C1):

- delegation with `issued_at`, with an unknown member, without
  `not_before`, with `revocation` `{"check":"none","max_age":60}`, with
  `{"check":"status"}`, with `check` `"crl"`, with `delegate` 8, with
  `commitments` `"all"` → `E_SCHEMA`;
- status with an unknown member, a non-hashref id → `E_SCHEMA`;
- `delegations` and `revocations` with 33 elements, not an array, or
  `null` → `E_SCHEMA`; a non-object element → `E_SCHEMA`;
- consent `authority` not a hashref → `E_SCHEMA`.

Root caveat rule (checked at step D1; ADR-0005, `warded/0.3`, RFC-0003 §4.1):

- a root delegation with neither `agreements` nor `counterparties` →
  `E_SCHEMA`, also when no consent uses it;
- a root with `agreements` only, and a root with `counterparties` only →
  VALID (the second has the same bytes as the baseline, kept as a named
  vector for the rule);
- a non-root link with neither (its parent restricted) → not `E_SCHEMA`
  but `E_AMPLIFICATION` (C12).

Spec and identifiers:

- a `warded/0.1` bundle, a well-formed `warded/0.2` bundle (an M2 bundle
  with a delegated consent), a well-formed `warded/0.3` bundle (the same
  with a restricted root), and well-formed `warded/0.4`, `warded/0.5`,
  `warded/0.6` and `warded/0.7` bundles (the same under each of these
  versions) → halt `E_UNSUPPORTED_SPEC`, `delegation_revocation: null`,
  `authority: null`, `lineage: null`, `depends_on: null`,
  `identities: null`, `key_basis: null`, `key_freshness: null`,
  `key_snapshots: null` (RFC-0004 §14.1 to §14.4; the `warded/0.7` bundle
  halts although its agreement is in the continuity set, which covers
  lineage elements only, §4.1);
- a delegation or status with `spec` `"warded/0.1"`, `"warded/0.2"`,
  `"warded/0.3"`, `"warded/0.4"`, `"warded/0.5"`, `"warded/0.6"` or
  `"warded/0.7"` → `E_SCHEMA` (statements are re-issued under each
  version, never carried forward, RFC-0004 §4.1);
- the fixed `delegation_id` vector (see "Valid baselines").

## Negotiation vector descriptor (M3)

```json
{
  "id": "064-inert-not-member-outsider-propose",
  "description": "Mallory, not a member, proposes; the event is inert.",
  "category": "adversarial",
  "invariants": ["NEG-001", "NEG-008"],
  "verification_time": "2026-12-08T12:00:00Z",
  "expected": {
    "verdict": "VALID",
    "error": null,
    "negotiation_id": "sha256:…",
    "state": "UNDER_DISCUSSION",
    "members": ["did:key:…", "did:key:…"],
    "heads": ["sha256:…"],
    "inert": [ { "event": "sha256:…", "code": "E_NOT_MEMBER" } ],
    "ignored_agreements": [],
    "candidates": [ { "version_id": "sha256:…", "…": "…" } ],
    "conflicts": [],
    "key_revocation": "unsupported",
    "identities": [],
    "key_basis": [],
    "key_snapshots": [],
    "conflict_check": "declared",
    "time": "declared"
  }
}
```

- `category`, `invariants`, `verification_time`: as for agreement vectors.
- `expected`: the exact result object of RFC-0005 §11.3, without `detail`
  (at the top level and inside each candidate `result`), with exactly its
  keys; each candidate has exactly the keys of RFC-0005 §10.1 (never
  `detail`), each candidate `result` exactly the keys of RFC-0004 §9.3
  (`key_freshness` included, which the negotiation result itself does not
  have, and `key_snapshots`, which both have), each conflict, subject and
  resolution object exactly the keys of RFC-0005 §10.4.2 and §10.4.3, and
  each `identities` and `key_basis` element exactly the keys of RFC-0002
  §7.5. `key_snapshots` (M6) follows the rule of agreement vectors in each
  of these results, over the `identities` of that result. Runners ignore
  `detail` where RFC-0005 §11.3 allows it, including on both sides of the
  standalone versus embedded comparison below.
- `key_history` and `expected_usage_error` (M6): as for agreement vectors.
  The same supplied key history reaches every embedded RFC-0004 run
  (RFC-0005 §9.8).
- `fixture` (M6): as for agreement vectors, except that the fixture's
  exact bytes may also be the agreement of an embedded `warded/0.7`
  bundle, and that a candidate or a conflict subject of `expected` (not a
  top-level member) has the `agreement_id` recorded for the fixture.

A runner verifies `negotiation.json` at `verification_time`, with the
supplied key history if any, with `VerifyNegotiation`, and compares every
field of `expected` exactly (parsed JSON, arrays in order). In addition,
each implementation's test suite MUST check, for every negotiation vector
whose result has candidates, that verifying each embedded bundle alone (its
canonical bytes, with the RFC-0004 entry point, at the same
`verification_time` and with the same supplied key history) gives exactly
the `result` of the candidate with that `version_id` (standalone versus
embedded equivalence, RFC-0005 §9.8).

## Required coverage for M3 (normative)

The vector set MUST contain at least the following `negotiation/` vectors,
all produced by the generator and reproduced by both implementations. Unless stated otherwise, each vector is built from the
MVP scenario of RFC-0005 §19 with one change: genesis `founders: [alice,
bob]`, `origin: [AGR-001]`, policy `member-invite`; events `e1 =
join(alice)`, `e2 = join(bob)`, `e3 = propose(bob, V2)`, `e4 =
invite(alice, charlie, e3)`, `e5 = join(charlie, e4)`; AGR-002 (`V2`) with
participants `alice`, `bob`, `charlie`. `agent-a` is never a participant of
AGR-002. Every embedded bundle and every event uses `warded/0.8`. Each item
is one vector unless it lists several.

MVP and snapshots (RFC-0005 §19 steps 2–7):

- the full sequence with all three consents to `V2` self-signed →
  VALID, state RESOLVED, `V2` ACCEPTED, `unadmitted: []`;
- the same with `alice`'s consent delegated to `agent-a` by a one-link
  chain scoped `agreements: [V2]`, `actions: ["agreement.consent"]`,
  `roles: [alice's role]`, with a fresh status → VALID, RESOLVED, `V2`
  ACCEPTED, the inner `authority` entry present;
- snapshots of the same scenario, each closed under `prev` and verified on
  its own: after `e2` → OPEN, `candidates: []`; after `e3` with the draft
  (`consents: []`) → UNDER_DISCUSSION, `V2` PENDING (inner INDETERMINATE
  `E_CONSENT_MISSING`, `unadmitted: [charlie]`); after `e5` without consents
  → `V2` PENDING, `unadmitted: []`.

AGR-001 unchanged (RFC-0005 §12.4, §19 step 9):

- an agreement vector holding the scenario's AGR-001 (`alice`, `agent-a`,
  `bob`, all self-signed) → VALID. The generator builds AGR-001 once and
  uses its `agreement_id` in the MVP genesis `origin`, so this vector's
  expected result is the standalone result of the very agreement the
  negotiation starts from, and no negotiation vector can change it;
- adversarial relabel: a member's `propose(agreement=V1)` with AGR-001's
  bundle embedded → VALID, that event inert `E_ORIGIN_PROPOSED`, `V1` not
  among the candidates (the embedded bundle passes O3, is not run, and `V1`
  is listed in `ignored_agreements`);
- AGR-001's bundle embedded with no `propose` naming it → INVALID
  `E_UNREFERENCED_AGREEMENT`;
- circumvention: `alice`'s consent to `V2` delegated under a delegation
  scoped `agreements: [V1]` → outer VALID, `V2` PENDING, inner INVALID
  `E_SCOPE`.

Retroactive revocation (§19 step 12): the delegated MVP variant plus a
second candidate `V3` (an agreement among `alice` and `bob`, proposed by
`alice`, self-signed), then `alice`'s status revoking `agent-a`'s
delegation added to the `V2` bundle → outer VALID, `V2` PENDING with inner
INVALID `E_REVOKED` (`participants` still `[alice, bob, charlie]`, read from
the agreement bytes), `V3` ACCEPTED, state PARTIALLY_RESOLVED (NEG-008).

Verdict codes (RFC-0005 §15), one vector each unless stated:

- `E_WRONG_NEGOTIATION` (an event of another negotiation);
  `E_DUPLICATE_EVENT` (the same payload twice, with identical and with
  different signature bytes, and with a first copy noted at V6 because of
  `alg: "X"`); a first copy with a forged signature before the valid copy
  → `E_SIGNATURE` (V8 fails before V4 reaches the later copy);
  `E_DUPLICATE_AGREEMENT`;
  `E_UNREFERENCED_AGREEMENT`, including two smuggling variants: a
  `warded/0.7` bundle (whose agreement, unlike its consents, is in the
  continuity set) and a `version: 2` bundle without `lineage`, each
  embedded with no `propose` or `declare-conflict` naming its `vid`;
- O3 counts every well-formed `propose`: an embedded bundle named only by
  an unusable `propose` (`alg: "X"`) → INDETERMINATE `E_UNSUPPORTED_ALG`,
  and one named only by an unresolved `propose` (a dangling `prev`) →
  INDETERMINATE `E_EVENT_MISSING`, each with its `vid` in
  `ignored_agreements`, never `E_UNREFERENCED_AGREEMENT`;
- `E_EVENT_MISSING` (a dangling `prev`, INDETERMINATE, every field
  computed); `E_PROPOSAL_CONTENT_MISSING` (an admitted proposal whose bundle
  is absent, candidate `result: null`);
- halts: `E_UNSUPPORTED_SPEC` for negotiation bundles with `spec`
  `"warded/0.7"` and `"warded/0.9"` (`negotiation_id: null`);
  `E_UNSUPPORTED_ADMISSION_POLICY` for policy `"unanimous-invite"`
  (`negotiation_id` set, everything else null);
- `E_UNSUPPORTED_ALG` on an event (`alg: "X"`);
- the reused codes: `E_SCHEMA`, `E_KEY` (a founder key and an invitee key
  in the RFC-0006 §6.5 list), `E_SIGNER_MISMATCH`, `E_SIGNATURE_ENCODING`,
  `E_SIGNATURE` (including an event signed with the `warded/v1/consent`
  tag), `E_DUPLICATE_PARTICIPANT` (a duplicate founder);
- a proposed `warded/0.6` bundle whose agreement is also `warded/0.6` (an
  admitted `propose` names its `vid`) → outer VALID, candidate PENDING,
  inner INDETERMINATE `E_UNSUPPORTED_SPEC` (`participants: null`,
  `version: null`, `agreement_id: null`, because the agreement fails
  RFC-0004 A1 in continuity mode: `warded/0.6` is below the continuity
  set; a proposed `warded/0.7` agreement has its structure, "Required
  coverage for M6 continuity");
- a proposed `version: 2` agreement with a valid `base` and no `lineage`
  (otherwise valid under `warded/0.8`) → outer VALID, inner INDETERMINATE
  `E_LINEAGE_MISSING` (inner `version_id` set, `agreement_id: null`),
  candidate `participants` set (A1–A5 pass), `version: 2`, `agreement_id:
  null`, `amends_origin: false` (this replaces the `warded/0.4`
  `E_UNSUPPORTED_VERSION` vector);
- an embedded `warded/0.9` element of depth 31 (its `vid` named by an
  admitted `propose`, although P1 rejects the bundle before any naming is
  looked at) → INVALID `E_DEPTH` (RFC-0005 §7.3), although the same element
  verified alone is INDETERMINATE `E_UNSUPPORTED_SPEC`;
- the other P1 codes on a negotiation bundle: `E_SIZE`, `E_UTF8`, `E_JSON`,
  `E_STRING`, `E_NUMBER` and `E_DUPLICATE_KEY`.

Schema (`E_SCHEMA`): unsorted `prev`; a duplicate entry in `prev`; an
unknown kind; the reserved kind `resolve`; a member of another kind (for example `proposal` in a
`propose`); a `role` member in an `invite`; an `authority` member on an
event; a founder list of 0 elements; `admission` with an extra member; an
event `spec` `"warded/0.7"` inside a `warded/0.8` negotiation bundle; a
founder and an invitee that fail the syntax rules of RFC-0002 §3.3 (for
example a `did:key` failing rules 1–4 of §3.1; `E_SCHEMA` at N1 and V1,
not `E_KEY`); a negotiation bundle `spec` that is not a string
(`E_SCHEMA` at B1, not a halt).

Inert codes (each with an outer VALID; RFC-0005 §9.7):

- `E_NOT_INVITED`: a non-founder joins without an invite; a founder's join
  carries an invite; a join cites an invite addressed to someone else; a
  join cites a valid invite that is not in its causal past (three or four
  vectors);
- `E_NOT_MEMBER`: an outsider (`mallory`) proposes; an outsider whose
  join is inert proposes on top of that join (`Member` needs an admitted
  join);
- `E_CAUSALITY`: an invite on a concurrent branch whose proposal is not an
  ancestor; a reject whose `proposal` names an admitted event of another
  kind (an invite); a `propose` whose `counters` is not an ancestor;
- `E_SELF_INVITE`: a member invites itself;
- `E_NOT_PROPOSER`: `bob` withdraws `alice`'s proposal;
- `E_ORIGIN_PROPOSED` (above);
- check order (the first failing check gives the code): an outsider
  proposing an agreement listed in `origin` → `E_NOT_MEMBER`; an outsider's
  reject whose proposal is not an ancestor → `E_NOT_MEMBER`; a self-invite
  whose proposal is not an ancestor → `E_CAUSALITY`.

Graph shapes:

- a diamond DAG (two concurrent events joined by a later event citing both);
- a join listed in `events` before the invite it cites, referencing it
  correctly → admitted (order independence);
- a dangling `prev` → INDETERMINATE `E_EVENT_MISSING` (above);
- an ancestor unusable because of `alg: "X"` → its descendants unresolved,
  one `E_UNSUPPORTED_ALG` note and no `E_EVENT_MISSING`;
- an honest descendant of an inert event (citing it only in `prev`) stays
  admitted;
- `charlie`'s `propose` whose only `prev` is an inert `mallory` event that
  itself cites `charlie`'s admitted `join` → admitted (`Anc` is computed
  through inert events, RFC-0005 §8, §9.7);
- a body reference to an inert proposal makes the referencing event inert
  (`E_CAUSALITY`).

Concurrency and status precedence (RFC-0005 §10.2, §13):

- the same `V` proposed concurrently by two members → one candidate, two
  `proposals`, two `proposers`;
- a withdraw concurrent with the final consent → ACCEPTED;
- a reject and a consent by the same participant → ACCEPTED;
- a reject by a member who is not a participant → recorded in
  `rejected_by`, candidate PENDING;
- a reject by a participant → REJECTED;
- only one of two proposals of the same `V` withdrawn → `withdrawn: false`,
  not WITHDRAWN; both withdrawn by their proposers → WITHDRAWN;
- a VALID bundle with a participant who never joined → UNATTRIBUTED;
- status precedence: a participant's reject and the proposer's withdraw of
  the same draft → WITHDRAWN (rule 3 before rule 4); a VALID bundle with a
  participant who never joined, plus the proposer's withdraw, or plus a
  participant's reject → UNATTRIBUTED (rule 2 before rules 3 and 4);
- a reject by a participant (`charlie`), with the candidate's bundle
  holding `alice`'s consent and a copy of it with different signature bytes
  (inner INVALID `E_DUPLICATE_CONSENT`, RFC-0004 §13) → still REJECTED,
  `participants` set (RFC-0005 §10.1);
- an outsider's inert `propose` naming an embedded bundle that no admitted
  `propose` names → outer VALID, the bundle not run, its `vid` in
  `ignored_agreements`, not among the candidates.

Negotiation states (RFC-0005 §10.3): OPEN; UNDER_DISCUSSION;
PARTIALLY_RESOLVED (`V2` ACCEPTED and a `V3` among a subset PENDING);
RESOLVED with a recorded rejection of another candidate; NO_AGREEMENT
(every candidate REJECTED or WITHDRAWN).

Permutation twins: at least 6 of the vectors above repeated with `events`
and `agreements` shuffled. The expected result is identical (RFC-0005 §13:
only the `error` of an INVALID bundle with several defects depends on array
order, and twins are not built from such bundles). A twin has the category
of its original. At least one twin pair with two notes (for example
`E_UNSUPPORTED_ALG` and `E_EVENT_MISSING`) pins the order of notes (V6, then
G1, then O4; the K1, K4 and V9 notes of M2b are pinned in "Required
coverage for M2b").

Limits, all within 1 MiB: 256 events → accepted, 257 → `E_SCHEMA`; 16
embedded bundles → accepted, 17 → `E_SCHEMA`; 16 `prev` entries →
accepted, 17 → `E_SCHEMA`; 32 founders → accepted, 33 → `E_SCHEMA`; 16
`origin` entries → accepted, 17 → `E_SCHEMA`; a genesis `nonce` of 64
bytes → accepted, 65 → `E_SCHEMA`; a genesis `title` of 256 bytes →
accepted, 257 → `E_SCHEMA`; a genesis `intent` of 4096 bytes → accepted,
4097 → `E_SCHEMA`; and
the deepest legal `warded/0.8` RFC-0004 bundle without `lineage` or
`key_events` (depth 5) embedded (depth 7) → its candidate `result` equals
its standalone result.

## Required coverage for M4 (normative)

M4 adds **no new category and no new file**: amendments, dependencies and
resolution declarations are members of RFC-0004 agreements and bundles
(`agreement/` vectors), and conflict declarations are RFC-0005 events
(`negotiation/` vectors). The vector set MUST contain at least the
following. Unless stated otherwise, agreement vectors use `alice` and
`bob` with self-signed consents; `V1` is a version 1, `V1b` its version 2
(`base: V1`, `lineage: [V1]`), and every lineage element is a `warded/0.8`
agreement object without consents. Negotiation vectors extend the M3
scenario (RFC-0005 §19 steps 1–9); `V1` there is AGR-001 (`alice`,
`agent-a`, `bob`). Each item is one vector unless it lists several.

Amendments (`agreement/`, RFC-0004 §10.2, A7):

- a version 2 → VALID, `agreement_id` = `V1`, `lineage: [V1]`; a version 3
  (`lineage: [V1, V1b]`) → VALID, `lineage` of two ids; a version 2 whose
  roles and commitments changed → VALID; a version 2 that adds a
  participant → VALID;
- a consent to a version 2 carrying `agreement_id` equal to its
  `version_id` → `E_WRONG_AGREEMENT`; a consent to `V1` placed in the
  bundle of `V1b` → `E_WRONG_AGREEMENT`;
- the standalone result of `V1`'s own bundle is byte-identical whether or
  not `V1b` exists (the generator builds `V1` once and uses it in both).

Lineage errors (`agreement/`, A1, A7):

- a lineage on a version 1 → `E_LINEAGE`; one element too many →
  `E_LINEAGE`; one element missing → halt `E_LINEAGE_MISSING`
  (INDETERMINATE, `version_id` set, `agreement_id`, `lineage`,
  `depends_on`, `delegation_revocation` and `authority` all `null`);
- a wrong `base` (the `version_id` of another version 1) → `E_LINEAGE`;
  lineage elements in the wrong order, or a lineage element with the
  wrong `version` → `E_LINEAGE`; a broken link inside a version-3 lineage
  (`L[1].base` not `vid(L[0])`) → `E_LINEAGE`;
- a lineage element failing A1 (unknown member, and `spec` `"warded/0.6"`,
  below the continuity set of RFC-0004 §4.1) → `E_SCHEMA`; failing A3 (a
  participant key in the RFC-0006 §6.5 list) → `E_KEY`; failing A2, A4
  and A5 → their codes;
- a participant of `V1` absent from `V1b` → `E_PARTICIPANT_DROPPED`; the
  same between two lineage elements of a version 3 →
  `E_PARTICIPANT_DROPPED`;
- `base` on a version 1, a version 2 without `base`, `version: 33`, a
  `lineage` of 32 elements, and a `lineage` that is not an array →
  `E_SCHEMA`; a `base` that is not a `hashref` (`vid(V1)` in uppercase
  hex, which A7.3 would report as `E_LINEAGE`) → `E_SCHEMA`;
- ordering: a version 2 with inverted validity and a bad lineage →
  `E_VALIDITY` (A5 before A7); a lineage element failing A1 and a wrong
  `base` → `E_SCHEMA` (A7.2 before A7.3); a dropped participant and a
  self-dependency → `E_PARTICIPANT_DROPPED` (A7.4 before A7.5); a version
  3 with lineage `[V1b, V1 plus an unknown member]` → `E_LINEAGE` (`L[0]`,
  of the wrong version, is checked completely before `L[1]`, A7.2); a
  version 3 with lineage `[V1 plus an unknown member]` only → halt
  `E_LINEAGE_MISSING` (A7.1 before the elements are inspected); a version
  2 with a wrong `base` that also drops a participant of `V1` →
  `E_LINEAGE` (A7.3 before A7.4);
- lineage elements are checked by A1–A5 only, each → VALID: an element
  whose `consent.rule` is `"majority"` (A8 applies to the agreement being
  verified only), a version 2 element whose `depends_on` names its own
  `agreement_id` in the lineage of a version 3 (self-dependency is checked
  for the agreement being verified only), and an element carrying
  `resolves` (syntax only).

New members (`agreement/`, A1, A7.5, RFC-0004 §10.3, §10.4):

- `depends_on` with one unpinned entry and with one pinned entry → VALID,
  `depends_on` echoed exactly; with 16 entries → VALID, with 17 →
  `E_SCHEMA`;
- `depends_on` unsorted, with a duplicate `agreement`, with an unknown
  member in an entry, empty, and with a `version` that is not a `hashref`
  → `E_SCHEMA`;
- a `depends_on` entry whose `agreement` is the agreement's own
  `agreement_id` (on a version 2, `V1`) → `E_DEPENDENCY`; one whose
  `version` pins a version of its own lineage → `E_DEPENDENCY`;
- `resolves` valid with and without `instruments` → VALID; with 16
  `versions`, and with 16 `instruments` → VALID; an `outcome` outside the
  five values, unsorted `versions`, duplicate `versions`, a single
  version, 17 versions, unsorted `instruments`, duplicate `instruments`,
  empty `instruments`, 17 `instruments`, and an unknown member →
  `E_SCHEMA`;
- each of the five `outcome` values once → VALID;
- `origin` listing a `version_id` → VALID (provenance only);
- the longest legal lineage: a version 32 with 31 lineage elements, within
  1 MiB → VALID; the deepest legal bundle with a lineage (depth 5) →
  VALID.

Delegated consent (`agreement/`, C13, RFC-0003 §7.3, ADR-0008 D2), each
with `alice`'s consent delegated to `agent-a`:

- to `V1b` under a leaf scoped `agreements: [V1]` → `E_SCOPE`; scoped
  `agreements: [V1b]` → VALID (counted);
- to a version 2 under a `counterparties`-only leaf → `E_SCOPE`;
- to a version 1 carrying `resolves` under a `counterparties`-only leaf →
  `E_SCOPE`; scoped `agreements: [Vres]` → VALID (counted);
- re-delegation (RFC-0003 §7.3, the root rule): a two-link chain whose
  root, issued by `alice` to `agent-a`, has `counterparties` only and
  `delegate: 1`, and whose child, issued by `agent-a` to `agent-b`, adds
  `agreements: [V1b]` (`agent-b` signs) → `E_SCOPE`; the same with the
  child listing `agreements: [Vres]` for a version 1 carrying `resolves`
  → `E_SCOPE`; a root scoped `agreements: [Vres]` with `delegate: 1` and
  a child scoped `agreements: [Vres]` → VALID (counted, a two-link
  `chain` in `authority`);
- every M2 and M3 scope vector keeps its code (version 1 agreements, where
  `version_id` equals `agreement_id`).

Conflicts, MVP (`negotiation/`, RFC-0005 §19 steps 10–11):

- step 10 snapshot: `e6 = declare-conflict(bob, [V1, V2])` with AGR-001's
  bundle embedded → VALID, one conflict UNRESOLVED with `affected` the
  four actors, `V2` still ACCEPTED, state RESOLVED; the standalone results
  of `V1` and `V2` equal those of the M3 vectors;
- step 11 approval: `Vres` (`alice`, `agent-a`, `bob`, `charlie`,
  `resolves: {versions: [V1, V2], outcome: "exception"}`), proposed,
  `agent-a` invited and joined, all four self-signed consents → `Vres`
  ACCEPTED, `effective: true`, conflict RESOLVED; the same with
  `charlie`'s consent delegated to `agent-c` (a party to nothing) by a
  one-link chain scoped `agreements: [Vres]` → RESOLVED;
- step 11 rejection: `agent-a` rejects `Vres` and does not consent →
  `Vres` REJECTED, `effective: false`, UNRESOLVED;
- `agent-a` rejects and also consents → `Vres` ACCEPTED, RESOLVED;
- `dave`, invited by `alice` (on the proposal of `Vres`) and joined, so a
  member but not a participant of `Vres`, rejects it → `dave` in
  `rejected_by`, no effect on the status of `Vres` or on the conflict;
- unilateral `Vab` (`alice`, `bob` only, fully consented) → `Vab`
  ACCEPTED, `missing_affected` lists `agent-a` and `charlie`,
  `effective: false`, UNRESOLVED;
- `Vres` fully consented but `agent-a` never joined → `Vres`
  UNATTRIBUTED, `effective: true`, RESOLVED (no join needed);
- `charlie`'s consent to `Vres` delegated to `agent-c` under a
  `counterparties`-only one-link chain → inner `E_SCOPE`, `effective:
  false`, UNRESOLVED.

Conflicts, edge cases (`negotiation/`):

- an outsider's `declare-conflict` → inert `E_NOT_MEMBER`, `conflicts:
  []`, the subject bundle in `ignored_agreements`;
- a declaration naming a version whose bundle is absent, together with a
  fully consented, in-force resolution `R` of that key whose participants
  include every actor of the absent version → VALID (`error: null`, no
  note), the subject's `agreement_id: null`, `affected: null`, `R`'s
  `missing_affected: null` and `effective: false`, the conflict
  UNRESOLVED (never RESOLVED: RFC-0005 O5, ADR-0008);
- a subject whose agreement fails RFC-0004 A1–A5 → the same: VALID, the
  subject's `agreement_id: null`, `affected: null`, UNRESOLVED;
- a subject whose agreement passes A1–A5 but is a version 2 embedded
  without its `lineage` → the subject's `agreement_id: null`, but
  `affected` is computed from its participants, and a fully consented,
  in-force resolution of the key makes the conflict RESOLVED (RFC-0005
  O5);
- an embedded bundle named only by an inert declaration →
  `ignored_agreements`; one named by no event at all → INVALID
  `E_UNREFERENCED_AGREEMENT`;
- `declare-conflict` with one version, 17 versions, unsorted `versions`, a
  `reason` of 1025 bytes, and a body member of another kind (`proposal`)
  → `E_SCHEMA`; a 1024-byte `reason` → accepted; a key of 16 versions
  whose 16 subject bundles are embedded (the whole budget of
  `agreements`; `V2`, a candidate and a subject, counts once) → VALID,
  the conflict UNRESOLVED with `resolutions: []` (RFC-0005 §17, large
  keys);
- the M3 step-9 vectors unchanged apart from re-minting and the intended
  differences listed at the top of this file (the circumvention vector's
  candidate `agreement_id`).

Conflicts, semantics (`negotiation/`, RFC-0005 §10.4):

- a second member declares the same key with another `reason` → one
  conflict, two `declarations`, two `declared_by`;
- the same member declares the same key twice (different `reason`) → one
  conflict, two `declarations`, one `declared_by` (sorted means without
  duplicates);
- overlapping keys `[V1, V2]` and `[V1, V2, V3]`, where `V3` is a version
  1 among `alice` and `bob` whose nonce the generator chooses so that `V3`
  sorts after both `V1` and `V2` (the shorter key is then a proper prefix
  of the longer one, which must sort first; comparing the canonical JSON
  of the keys would put it second) → two conflicts, the shorter key
  first, each matching only the resolution with exactly its key; a second
  vector, with the same `V3`, declaring the version sets {`V1`, `V2`,
  `V3`} and {`V2`, `V3`} (each sorted; since `V3` sorts last, the shorter
  key is not a prefix of the longer one and sorts after it) → the longer
  key first;
- a resolution whose `validity` has ended at `at` → inner VALID with
  `window: "AFTER_VALIDITY"`, `effective: false`;
- `outcome: "amendment"` with `instruments: [V1b]`: `V1b` absent from the
  candidates → listed in `missing_instruments`; `V1b` a candidate but not
  VALID (missing a consent) → listed; an instrument that is VALID but
  whose lineage does not contain a key version → listed; `V1b` VALID and
  within its window → `missing_instruments: []`, `effective: true`;
- `outcome: "amendment"` with no `instruments`, consented by every
  affected actor → `missing_instruments: []`, `effective: true`, RESOLVED
  (the outcome is a consented label, RFC-0005 §10.4.3);
- a stale key: `V1c` (a version 2 of `V1` adding `dave`, who neither
  joins nor consents to anything else) is a candidate, and a conflict on
  `[V1, V2]` is resolved by the four original actors → RESOLVED (`dave`
  is not in `affected`), and the subject `V1` shows `later_versions:
  [V1c]` (RFC-0005 §10.4.4: RESOLVED covers the exact versions only);
- a subject with two later versions: `V1b` and its version 3 `V1d`
  (lineage `[V1, V1b]`), both candidates, `V1d`'s nonce chosen by the
  generator so that its `version_id` sorts before `V1b`'s → the subject
  `V1` shows `later_versions: [V1d, V1b]` (sorted by `version_id`, not by
  version).

Amendment candidates (`negotiation/`, RFC-0005 §10.1, §12.4):

- `V1b` proposed in the MVP negotiation (`origin: [V1]`) → admitted;
  candidate `version: 2`, `agreement_id` = `V1`, `amends_origin: true`;
  ACCEPTED only with the consents of `alice`, `agent-a` and `bob` and the
  join of `agent-a`;
- `propose(V1)` → still inert `E_ORIGIN_PROPOSED`;
- a genesis whose `origin` also lists `V1b`'s `version_id` → `propose(V1b)`
  inert `E_ORIGIN_PROPOSED`;
- a genesis whose `origin` lists only `V1b`'s `version_id` (not `V1`) →
  `propose(V1)` admitted, candidate `V1` with `version: 1`, `agreement_id`
  = `V1` and `amends_origin: false` (the limit of RFC-0005 §12.4 item 4);
- a `V1b` whose `depends_on` names its own `agreement_id` (`V1`),
  proposed with its full lineage → candidate `version: 2`, `agreement_id:
  null`, `amends_origin: false`, inner INVALID `E_DEPENDENCY`;
- a `V1b` candidate whose bundle lacks its lineage → PENDING (inner halt
  `E_LINEAGE_MISSING`), `version: 2`, `agreement_id: null`,
  `amends_origin: false`;
- a `V1b` bundle poisoned with a junk consent (inner INVALID) → candidate
  `agreement_id` and `amends_origin` unchanged (read from the bytes);
- a `V1b` bundle whose `lineage` has one element too many (`[V1, V1]`, a
  member that `vid(V1b)` does not cover) → candidate `version: 2`,
  `agreement_id: null`, `amends_origin: false`, inner INVALID `E_LINEAGE`,
  PENDING (RFC-0005 §17, lineage poisoning); a version 1 (`V2`) whose
  bundle carries a `lineage` → candidate `version: 1`, `agreement_id:
  null`, inner INVALID `E_LINEAGE`, PENDING;
- the deepest legal `warded/0.8` RFC-0004 bundle with a `lineage` (depth
  5) embedded as a candidate (depth 7) → its candidate `result` equals its
  standalone result (RFC-0005 §7.3, §20).

Permutation twins: at least six M4 vectors repeated with `events`,
`agreements` and the order of independent elements shuffled (never the
order of a `lineage`, which is fixed), including the missing-subject
vector, the redeclaration vector and the overlapping-keys vector, with
identical expected results. They pin the order of `conflicts` (element-wise by key),
`affected`, `declared_by`, `declarations` and `resolutions`.

Cross-checks: the Go and the clean-room TypeScript verifiers produce
byte-identical parsed results on every vector, and every embedded
candidate result equals its standalone RFC-0004 result (including for
amendments, whose embedded bundle carries its `lineage`).

## Key event log vector descriptor (M2b)

```json
{
  "id": "040-k9-threshold-not-met",
  "description": "RFC-0002 K9.2: a rotation reveals one rotation key where its parent requires two.",
  "category": "invalid",
  "invariants": ["NEG-003"],
  "expected": {
    "verdict": "INVALID",
    "error": "E_KEL_AUTHORITY",
    "identities": null
  }
}
```

- `category`, `invariants`: as for agreement vectors.
- No `verification_time`: `VerifyKeyEvents` takes no time (RFC-0002 §8),
  and a `keys/` descriptor has no such member.
- `expected`: the exact result object of RFC-0002 §8, without `detail`:
  exactly the keys `verdict`, `error` and `identities`, each identity
  report with exactly the six keys of RFC-0002 §7.5, also for a witnessed
  identity (M6): a log has no verification time, so it has neither
  checkpoints nor `key_freshness`. `VerifyKeyEvents` takes no supplied key
  history either (RFC-0002 §6.6), so there is no `key_snapshots`.

A runner verifies `key-event-log.json` with `VerifyKeyEvents` and compares
every field of `expected` exactly (parsed JSON; `identities` and each
`compromised` list in order).

Example `expected` for a VALID log holding an inception and one rotation:

```json
{
  "verdict": "VALID",
  "error": null,
  "identities": [
    { "identity": "did:warded:…", "tip": "sha256:…", "sequence": 1,
      "terminal": false, "fork": null, "compromised": [] }
  ]
}
```

## Required coverage for M2b (normative)

The vector set MUST contain at least the following. `alice-w` is a
`did:warded` identity whose inception names the op key `alice-op-1` and
commits to the rotation keys `alice-rot-1`, `alice-rot-2` and
`alice-rot-3` with threshold 2. Unless stated otherwise, each rotation is
signed by two rotation keys its parent committed to and, if it names one,
by its new op key, and commits to fresh rotation keys; rotation 1 names
`alice-op-2` and rotation 2 names `alice-op-3`. A soft rotation has no
`compromised` member; a hard rotation declares the keys the vector names.
`bob-w` is a second identity built the same way from `bob-op-1` and
`bob-rot-1` to `bob-rot-3`. Each item is one vector unless it lists
several.

Key event logs (`keys/`, RFC-0002 §5, §6, §8):

- constructions, each a VALID vector whose description quotes the values,
  so that any change to the hashing or the encoding breaks it:
  - **fixed identity**: the complete inception payload of `alice-w`, its
    `event_id`, and the identifier `did:warded:` followed by the 64 hex
    digits of that `event_id` (RFC-0002 §2.2);
  - **fixed commitment**: a rotation key, the `nonce` of the inception
    that commits to it and the resulting `nextdigest`, with the rotation
    that reveals the key in the log (K9 accepts it only if the digest
    matches);
  - **salted commitments**: one rotation key committed by two inceptions
    with different nonces, and the two different digests (RFC-0002 §5.5);
- valid:
  - an inception alone → one report with `sequence: 0`, `tip` its
    `event_id`, `terminal: false`, `fork: null`, `compromised: []`;
  - inception, soft rotation 1, hard rotation 2 declaring `alice-op-1`,
    terminal rotation 3 → `sequence: 3`, `terminal: true`,
    `compromised: [alice-op-1]`;
  - a rotation that keeps its parent's op key; a rotation signed by all
    three committed rotation keys; an inception committing to one
    rotation key with threshold 1; a parent committing to 8 rotation keys
    and a rotation signed by all 8 and by its op key (9 signatures);
  - two identities in one log → reports sorted by identifier; an empty
    log (`"key_events": []`) → `identities: []`;
  - bounds that are accepted: a `nonce` decoding to 64 bytes; a terminal
    rotation 16 declaring 16 op keys, those of its 16 ancestors (the
    inception and 15 rotations naming `alice-op-2` to `alice-op-16`) →
    `sequence: 16`, `terminal: true`, 16 keys in `compromised`;
  - a rotation listed before its parent, and at least three permutation
    twins of logs holding several identities or a fork → identical
    results (K8 does not depend on order);
- P1: a log that is not well-formed JSON → `E_JSON`, and one with a
  duplicate member name → `E_DUPLICATE_KEY`;
- `E_SCHEMA` (L1, K1): a log with an extra member, with a `spec` member,
  with another `type`, without `key_events`, with `key_events` not an
  array, and with 257 key events (256 → VALID); an element that is not an
  object; a key event with a `spec` member, with an unknown member, an
  inception with `identity`, `prev`, `compromised` or `seals`, and a
  rotation with exactly one of `key` and `next`; `sequence` 1 on an
  inception, and 0 and 65536 on a rotation; `threshold` 0 and greater
  than the number of digests; 0 and 9 digests; unsorted and duplicate
  `digests`; `compromised` empty, unsorted and with 17 entries; `seals`
  empty, unsorted and with 257 entries (256 → VALID); a `nonce` decoding to
  15 and to 65 bytes; an `identity` with uppercase hex digits, with 63
  digits, and with a `did:key` after `did:warded:`; signatures not
  ascending by `key`, two signatures with the same `key`, 0 and 10
  signatures; a signature `key` that is a `did:warded`; a payload `type`
  outside the reserved family: `"warded.key-event."` (empty suffix),
  `"warded.key-event.Witness"` (uppercase), a suffix of 33 characters,
  and `"warded.key-event-log"`;
- `E_UNSUPPORTED_KEY_EVENT` (K1, INDETERMINATE): an element whose
  `payload.type` is `"warded.key-event.witness"`, with otherwise arbitrary
  members and no signatures, beside the inception of `alice-w` → her
  report unaffected; the same element and an element with `alg: "X"`, as
  permutation twins → `E_UNSUPPORTED_KEY_EVENT` in both orders (pending
  notes, RFC-0002 §6.1); the same element followed by a key event that
  fails K1 → INVALID `E_SCHEMA`; an element whose `payload.type` has a
  suffix of 32 characters, the longest reserved one →
  `E_UNSUPPORTED_KEY_EVENT`;
- `E_KEY` (K2): the op key, a `compromised` entry and a signature `key`,
  each in the RFC-0006 §6.5 list (three vectors);
- `E_DUPLICATE_KEY_EVENT` (K3): the same rotation twice, with identical
  signatures and signed by another pair of rotation keys;
- `E_UNSUPPORTED_ALG` (K4, INDETERMINATE): a rotation with `alg: "X"`,
  its identity reported as if the rotation were absent; the same rotation
  followed by its usable child (a gap as well) → still `E_UNSUPPORTED_ALG`;
  a key event with `alg: "X"` followed by an INVALID one → INVALID;
- `E_SIGNATURE_ENCODING` and `E_SIGNATURE` (K5, K6): an encoding failure,
  a forged signature, and a key event signed with the `warded/v1/consent`
  tag; a rotation whose first signature is forged and whose second is
  badly encoded → `E_SIGNATURE_ENCODING` (K5 checks every signature
  before K6 verifies any);
- K7: an inception signed by its op key and another key, and one signed by
  another key only → `E_KEL_AUTHORITY`; an inception committing to its own
  op key → `E_KEL`;
- K9, one vector per clause: `E_KEL` for an `identity` that is not the
  parent's, a `sequence` that is not the parent's plus 1, and a successor
  of a terminal rotation; `E_KEL_AUTHORITY` for fewer revealed rotation
  keys than the threshold, an extra signer that is neither a revealed
  rotation key nor the new op key, a new op key that does not sign, and a
  new op key that is one of the revealed rotation keys, a revealed
  rotation key that was the op key of an ancestor (its parent committed
  it again, §5.7 rule 4), and a terminal rotation also signed by its
  parent's op key (rule 3: only revealed rotation keys sign it); `E_KEL`
  for a `compromised` entry that is not the op key of an ancestor, a new
  op key that the rotation itself or an ancestor declares compromised
  (the parent, and an ancestor other than the parent: rotation 3 naming
  the key that hard rotation 1 declared), and a rotation committing to
  its own op key;
- K9 clause 3, no promotion (RFC-0002 §5.7; ADR-0009, confirmation 11):
  `E_KEL` for a new op key that an ancestor other than the parent
  committed as a rotation key (a key the parent committed is a revealed
  rotation key, `E_KEL_AUTHORITY` above): an inception committing to
  `alice-rot-1` and `alice-rot-2` with threshold 1, a rotation 1, and a
  rotation 2 whose new op key is `alice-rot-2`, which the inception
  committed and no rotation revealed; after the inception and rotations 1
  and 2 of `alice-w`, a rotation 3 whose new op key is a rotation key
  that rotation 1 committed and rotation 2 revealed, and a rotation 3
  whose new op key is `alice-rot-3`, which the inception committed, three
  events up, and no rotation revealed; and the first of these logs with,
  listed before rotation 2, a rotation 1 signed by `alice-rot-2` alone
  among the rotation keys and by `mallory-op`, naming `mallory-op` and
  declaring `alice-op-1` → `E_KEL` (K9 accepts that rotation on its own,
  then rejects the promotion: a thief of an op key can never sign a
  rotation of its chain, so it cannot fork the identity);
- K9 clause 3, scope of no promotion (RFC-0002 §5.7, §6.3, §10): after a
  fork at sequence 1 of `alice-w` made by rotation keys of the inception,
  a rotation 2 of one branch whose new op key, `alice-rot-10`, only the
  rotation 1 of the other branch committed → `E_KEL_DUPLICITY`
  (INDETERMINATE, fork 1: no promotion checks the commitments of
  `Anc(R)` only, and a verifier that also checked other branches would
  report `E_KEL`); and, after the inception, rotation 1, hard rotation 2
  and terminal rotation 3 of `alice-w`, a rotation 5 (child of a
  rotation 4 that follows the terminal rotation) whose new op key
  `alice-rot-9` rotation 2 committed and no rotation revealed, listed
  before a rotation 3 of rotation 2 that fails clause 2 → `E_KEL` (an
  event of `Anc(R)` without `next` is skipped, not an end of the walk: a
  verifier that stopped there would report `E_KEL_AUTHORITY`);
- order of checks: an unauthorized rotation listed before a key event
  that fails K1 → `E_SCHEMA` (K9 starts only after K1–K7 have run for
  every element); a rotation 2 that fails K9 clause 2, listed before its
  parent rotation 1, which fails K9 clause 1 → `E_KEL_AUTHORITY` (K9
  follows array order, not `sequence`);
- missing events and forks (INDETERMINATE): a rotation whose parent is
  absent → `E_KEL_MISSING`, the identity reported from its inception; a
  rotation of an identity whose inception is absent → `E_KEL_MISSING`,
  `identities: []` (ADR-0009, confirmation 2); two rotations of
  the same parent → `E_KEL_DUPLICITY`, `fork` set to their `sequence`,
  `tip` the parent, `compromised` the union over both branches; two
  forks, at sequence 1 and at sequence 2 on one branch, as permutation
  twins (the fork at sequence 2 listed first in one of them) →
  `E_KEL_DUPLICITY`, `fork: 1` (the smallest forking sequence), `tip` the
  inception, `compromised` the union over every branch; a gap and a fork
  in one log → `E_KEL_MISSING`; a dangling rotation with `sequence`
  65535, the largest accepted → `E_KEL_MISSING`.

Agreements with `did:warded` actors (`agreement/`, RFC-0004 §8, RFC-0002
§7). Unless stated otherwise the participants are `alice-w` and `bob` (a
`did:key`), both consents are self-signed, `alice-w`'s by `alice-op-1`,
and `key_events` holds the inception of `alice-w`:

- judgements:
  - the baseline → VALID, `key_revocation: "unsupported"` (`bob` is a
    `did:key`), `identities` with one report (`sequence: 0`),
    `key_basis: []`;
  - participants `alice-w` and `bob-w`, with both inceptions → VALID,
    `key_revocation: "unchecked"`; the same without `bob-w`'s consent →
    INDETERMINATE `E_CONSENT_MISSING`, still `"unchecked"` (only counted
    consents are considered); the same with `alice-w`'s consent delegated
    to `agent-a` (a `did:key`) and `bob-w`'s self-signed → VALID, still
    `"unchecked"` (delegates are not relied-on actors, RFC-0002 §9.4);
  - soft rotation 1 added → VALID, `key_basis` `[{"actor": alice-w,
    "key": alice-op-1, "basis": "superseded"}]`, report `sequence: 1`;
    a rotation 1 that keeps `alice-op-1` → VALID, `key_basis: []`; soft
    rotation 1 added and `alice-w`'s consent delegated to `agent-a`, the
    delegation and its status both signed by `alice-op-1` → VALID, one
    `key_basis` entry (identical triples are listed once);
  - hard rotation 1 declaring `alice-op-1` → INDETERMINATE
    `E_KEY_COMPROMISED`, `state: "PROPOSED"`, `missing_consents:
    [alice-w]`; the same rotation also listing the seal of the consent →
    VALID, basis `"sealed"`. This is the **fixed seal** vector: its
    description quotes the consent payload and its seal (RFC-0002 §5.5);
  - soft rotation 1 and rotation 2 declaring `alice-op-1` →
    `E_KEY_COMPROMISED`; the same bundle without rotation 2 (withheld) →
    VALID, basis `"superseded"`, report `sequence: 1` (two vectors,
    ADR-0009 scenario S4);
  - after hard rotation 1, the same consent payload re-signed by
    `alice-op-2` → VALID, `key_basis: []`; both copies in `consents` →
    `E_DUPLICATE_CONSENT`;
  - after rotation 1 and a terminal rotation 2: a consent by `alice-op-2`
    → VALID, basis `"superseded"`, report `terminal: true`; a consent by
    `alice-op-3`, which no event introduces → `E_KEY_UNKNOWN`;
- missing and conflicting key state:
  - no key events → `E_KEL_MISSING`, the report with `tip`, `sequence`,
    `terminal` and `fork` `null` and `compromised: []`; rotation 2 present
    without rotation 1 (a gap) → `E_KEL_MISSING`; a consent by
    `alice-op-2` with only the inception → `E_KEY_UNKNOWN`;
  - a fork at sequence 1 (two rotations of the inception signed by
    different pairs of rotation keys): a consent by `alice-op-1` → VALID,
    basis `"superseded"`; the same when one branch keeps `alice-op-1` as
    its op key (KS4 does not apply: the inception, before the fork, also
    names it) → VALID; a consent by a key that only one branch
    introduces → `E_KEL_DUPLICITY`, report `fork: 1`; a declaration of
    `alice-op-1` on one branch → `E_KEY_COMPROMISED`, also when that
    branch lists the consent's seal (seals after a fork are ignored);
  - forgery: a consent for `alice-w` signed by `mallory-op` →
    INDETERMINATE `E_KEY_UNKNOWN`, not `E_SIGNER_MISMATCH` (RFC-0002
    §9.5); the same with the valid key events of a `did:warded` identity
    whose op key is `mallory-op` → still `E_KEY_UNKNOWN`;
  - overlapping conditions, decided by the first matching rule of
    KeyState (RFC-0002 §7.1): a gap and a consent by `mallory-op` →
    `E_KEL_MISSING` (KS2, not KS3); hard rotation 1 declaring
    `alice-op-1` and a dangling rotation 3 (rotation 2 withheld), with the
    consent by `alice-op-1` → `E_KEL_MISSING` (KS2, not KS5); a fork at
    sequence 1 and a consent by `mallory-op` → `E_KEY_UNKNOWN` (KS3, not
    KS4); a fork at sequence 1 whose rotation 2 on one branch declares
    the op key that its parent on that branch introduced, and a consent
    by that key → `E_KEL_DUPLICITY` (KS4, not KS5); a fork at sequence 2
    whose rotation 1 lists the consent's seal, and a consent by a key that
    only one branch introduces → `E_KEL_DUPLICITY` (KS4, not ok(sealed))
    (five vectors);
- delegations and statuses, with `alice-w`'s consent delegated to
  `agent-a` by a one-link chain (`check=status`) and a fresh status from
  `alice-w`:
  - delegation and status signed by `alice-op-1` → VALID, one `authority`
    entry with participant `alice-w`;
  - after hard rotation 1 declaring `alice-op-1`: the delegation signed
    by `alice-op-1` and the status by `alice-op-2` → INDETERMINATE
    `E_KEY_COMPROMISED`, recorded at D9 and noted at C10 when the chain
    reaches the delegation, the consent not counted, `missing_consents:
    [alice-w]`, `authority: []`; the delegation signed by `alice-op-2` and
    the fresh status by `alice-op-2`, plus a status signed by `alice-op-1`
    that lists the link in `revoked` → VALID, no revocation: S8 adds no
    note, since `alice-op-1` is in the issuer's chain, and the `revoked`
    list of a status not judged ok counts only for delegations signed by
    its own key (RFC-0002 §7.4; ADR-0009, confirmation 10); the same with
    rotation 1 also listing the seal of that `alice-op-1` status →
    INVALID `E_REVOKED` (a sealed status is judged ok and revokes every
    delegation of its issuer); the delegation signed by `alice-op-1` and
    sealed by rotation 1, the fresh status by `alice-op-2`, plus an
    unsealed status signed by `alice-op-1` that lists the link in
    `revoked` → INVALID `E_REVOKED` (a declared key still revokes what it
    signed); the same with the delegation re-signed by `alice-op-2`
    instead of sealed (same payload, same `delegation_id`) → VALID, no
    revocation (the re-signed copy is out of the declared key's reach);
    the delegation signed by `alice-op-2` and, as the only status, one
    signed by `alice-op-1` that lists the link in `active` →
    INDETERMINATE `E_REVOCATION_STALE` (C15: S8 adds no note, since
    `alice-op-1` is in the issuer's chain), the consent not counted; the
    same with a fresh status signed by `alice-op-2` added → VALID, the
    older status ignored; the VALID bundle above with the status signed
    by `alice-op-1` that lists the link in `revoked`, with an authentic
    rotation 2 added that seals that status → INVALID `E_REVOKED` (adding
    a key event turns VALID into INVALID, and withholding it turns the
    result back: RFC-0002 §9.3; ADR-0009, confirmation 12) (eight
    vectors);
  - hard rotation 1 declaring `alice-op-1` and listing the seals of the
    delegation and of the status, both signed by `alice-op-1` → VALID,
    one `key_basis` entry with basis `"sealed"`. Its description quotes
    both payloads and their seals, the **fixed seals** of the delegation
    and revocation-status tags;
  - a fork at sequence 1, the delegation and the fresh status signed by
    `alice-op-1` (judged ok, superseded), plus a status signed by a key
    that only one branch introduces, listing the link in `revoked` →
    VALID, no revocation and no note: S8 judges that status
    `E_KEL_DUPLICITY`, its key is in the issuer's chain, and its `revoked`
    list counts only for delegations signed by that key (confirmation
    10); the same bundle with the other branch withheld → INVALID
    `E_REVOKED` (that status is then judged ok and revokes every
    delegation of its issuer: withholding a key event can make a result
    INVALID, RFC-0002 §9.3; ADR-0009, confirmation 12);
  - an unused delegation issued by `bob-w`, without key events of `bob-w`
    → VALID: D9 records `E_KEL_MISSING` without a note, and `identities`
    also reports `bob-w`, an issuer that is not a participant, with
    `tip`, `sequence`, `terminal` and `fork` `null`; the same delegation
    with `alg: "X"` → INDETERMINATE `E_UNSUPPORTED_ALG` (D6), and
    `bob-w` absent from `identities` (KeyState is not called for it);
  - a status naming `alice-w` as issuer, signed by `mallory-op`, that
    lists the link in `revoked` → no revocation: INDETERMINATE
    `E_KEY_UNKNOWN` (S8), the consent counted, `state: "ACCEPTED"`; a
    status of `bob-w`, whose key events are absent, that lists the link
    in `revoked` → INDETERMINATE `E_KEL_MISSING` (S8: the key is outside
    the issuer's chain), the consent counted, `identities` also reporting
    `bob-w` with `null` members;
  - after hard rotation 1 declaring `alice-op-1`, a two-link chain whose
    root, issued by `alice-w` to `agent-a`, is signed by `alice-op-1` →
    INDETERMINATE `E_KEY_COMPROMISED` (D9, noted at C10 when the chain
    resolved from the leaf reaches the root), `authority: []`;
  - C14a: `bob`'s consent delegated to `alice-op-1`, the op key of the
    participant `alice-w` → INDETERMINATE `E_PARTY_KEY`, the consent not
    counted; `alice-w`'s consent delegated to `alice-op-1` →
    `E_PARTY_KEY`; promotion: `alice-w`'s consent delegated to `agent-a`
    → VALID, and the same bundle with a rotation 1 of `alice-w` whose op
    key is `agent-a` → `E_PARTY_KEY`; collusion: with participants
    `alice-w` and `bob-w`, `alice-w`'s consent delegated to `agent-a`, and
    a rotation 1 of `bob-w` whose op key is `agent-a` → `E_PARTY_KEY`
    (through C14a, a rotation that makes a delegate an op key adds an
    `E_PARTY_KEY` note, not an INVALID code, ADR-0009, confirmation 6;
    like any added key event, it can still make a result INVALID
    `E_REVOKED` through a revocation status, for example one that the
    delegate's key signed for that identity, RFC-0002 §9.3, ADR-0009,
    confirmation 12); a three-link
    chain whose middle audience is `alice-op-1` → `E_PARTY_KEY` (C14a
    checks the audience of every link);
  - with participants `alice-w` and `bob-w`, a `counterparties` caveat
    listing `bob-op-1` instead of `bob-w` → `E_SCOPE`;
  - order of `key_basis`: with participants `alice-w` and `bob-w`, after
    soft rotations of both, three `"superseded"` judgements made at D9
    (`alice-op-2`), S8 (`alice-op-1`) and C9a (`bob-op-1`) → VALID,
    `key_basis` sorted by actor, then key, not in the order of the steps
    (RFC-0002 §7.5);
  - a non-root link issued by `alice-w` → `E_AUTHORITY_CHAIN` (C11);
- no promotion (RFC-0002 §5.7; ADR-0009, confirmation 11): the identity
  of the `keys/` promotion vector as a participant, its consent signed by
  its inception op key `alice-op-1`, with the three key events of that
  vector → INVALID `E_KEL`; the same with the thief's rotation 1 listed
  before rotation 2 → INVALID `E_KEL`: the thief cannot repudiate the
  genuine consent (two vectors);
- forms and keys: a `did:warded` `signature.key` on a consent, a
  delegation and a status → `E_SCHEMA` (C1, D1, S1); a `did:warded`
  delegation `audience` → `E_SCHEMA`; a participant, a delegation issuer
  and a status issuer `did:warded` failing W1 → `E_SCHEMA`; for a
  `did:warded` actor, a `signature.key` in the RFC-0006 §6.5 list on a
  self-signed consent, a delegation and a status → `E_KEY` (C6, D5, S4);
- amendments: a version 2 that adds `alice-w` beside the `did:key` `alice`
  of version 1 → VALID; a version 2 that replaces `alice` by `alice-w` →
  `E_PARTICIPANT_DROPPED` (RFC-0004 A7.4);
- key event defects in a bundle: at least one vector per code of K1–K9
  above, including defects in key events of an identity that no statement
  of the bundle names (K1–K9 validate every element), and the two
  order-of-checks vectors of `keys/` (an unauthorized rotation before an
  element that fails K1 → `E_SCHEMA`; a rotation 2 that fails K9 clause 2
  before its parent, which fails clause 1 → `E_KEL_AUTHORITY`);
- poisoning: an authentic rotation chained to `alice-w`'s inception but
  signed by keys it never committed to → INVALID `E_KEL_AUTHORITY`; a
  dangling rotation naming an identity the bundle does not judge → VALID;
  a dangling rotation naming `alice-w` → `E_KEL_MISSING`; an extra key
  event with `alg: "X"` → INDETERMINATE `E_UNSUPPORTED_ALG`; an extra key
  event of the reserved type `"warded.key-event.witness"` →
  INDETERMINATE `E_UNSUPPORTED_KEY_EVENT`, `state: "ACCEPTED"`; the
  complete key events of an unrelated identity → VALID, that identity
  absent from `identities`;
- order of notes, with participants `alice-w` and `bob-w`: a bundle with
  a K4 note (a key event with `alg: "X"`), an S8 note (`E_KEY_UNKNOWN`: a
  status of `alice-w` signed by `mallory-op`) and a C10 note (`bob-w`'s
  consent delegated by a delegation of `bob-w`, whose key events are
  absent: `E_KEL_MISSING`, recorded at D9) → `error`
  `E_UNSUPPORTED_ALG`; the same without the K4 note → `E_KEY_UNKNOWN`
  (although D9 runs before S8); without the K4 and S8 notes →
  `E_KEL_MISSING`; the first bundle with a key event of a reserved type
  added → `E_UNSUPPORTED_KEY_EVENT` (four vectors);
- limits: `key_events` with 256 elements → accepted; with 257, not an
  array, or `null` → `E_SCHEMA`; the deepest legal `warded/0.8` bundle,
  through `key_events` (depth 6) → VALID.

Negotiations (`negotiation/`, RFC-0005 §9.4, V9). Unless stated
otherwise, the M3 scenario with `alice-w` in place of `alice`, her key
events in the outer `key_events` and in each embedded bundle that holds
her consent:

- the MVP sequence → VALID, RESOLVED, outer `identities` reporting
  `alice-w`, `key_revocation: "unsupported"` (the other actors are
  `did:key`); a variant in which every actor of an established event is a
  `did:warded` → `"unchecked"`;
- events signed by a superseded key → VALID, `key_basis` with basis
  `"superseded"`; an event sealed by a later hard rotation → basis
  `"sealed"`, its description quoting the event payload and its seal (the
  **fixed seal** of the negotiation event tag);
- events noted at V9 are unestablished (RFC-0005 §8, G2), after a hard
  rotation of `alice-w` that declares `alice-op-1`:
  - her `join` sealed by that rotation, and her `invite` of `charlie`
    signed by `alice-op-1` and not sealed → INDETERMINATE
    `E_KEY_COMPROMISED`: the invite is not listed in `inert`; `bob`'s
    `reject` of the proposal with the invite in `prev` → admitted;
    `charlie`'s `join` citing the invite → resolved, inert
    `E_NOT_INVITED`;
  - her `join` signed by `alice-op-1` and not sealed, and her `invite`
    signed by `alice-op-2` → `E_KEY_COMPROMISED`, the invite inert
    `E_NOT_MEMBER`; the same with the `join` re-signed by `alice-op-2`
    (same payload, same `event_id`) → VALID, every event admitted;
  - an event of a `did:warded` outsider whose key events are absent →
    `E_KEL_MISSING`, the event unestablished, not inert;
- unresolved events count for the key members (RFC-0005 §11.3,
  RFC-0002 §9.4): the all-`did:warded` variant plus a `join` of `charlie`
  whose only `prev` names no event → `E_EVENT_MISSING`, the join
  unresolved but established, so `key_revocation: "unsupported"`; the MVP
  plus a `join` of `bob-w` whose only `prev` names no event, signed by a
  key that a soft rotation of `bob-w` supersedes → `E_EVENT_MISSING`, the
  join unresolved but judged at V9: `bob-w` in `identities` and its key in
  `key_basis` (`"superseded"`);
- each V9 code: `E_KEL_MISSING` (no outer key events), `E_KEY_UNKNOWN`
  (an event for `alice-w` signed by `mallory-op`), `E_KEY_COMPROMISED`
  and `E_KEL_DUPLICITY`;
- two events noted at V9 with different codes, as permutation twins of
  `events` → the same `error` in every order: the code of the event with
  the smaller `event_id`; twins of a bundle with a V9 note and a G1 note
  (a dangling `prev` elsewhere) → the V9 code; twins of a bundle with a V6
  note and a V9 note → `E_UNSUPPORTED_ALG`; twins of a bundle whose outer
  `key_events` holds an element with `alg: "X"` (a K4 note) and whose
  `events` produce a V9 note → `E_UNSUPPORTED_ALG` (K4 before V9); the
  same with an element of a reserved type added to `key_events` →
  `E_UNSUPPORTED_KEY_EVENT` (K1 first);
- an invite and a join of a `did:warded` invitee → admitted, listed in
  `members`;
- embedded key events are independent: an embedded bundle whose
  participant `alice-w` has key events only in the outer `key_events` →
  inner INDETERMINATE `E_KEL_MISSING`, candidate PENDING; embedded bundles
  carrying their own key events → each candidate `result` equals the
  standalone result;
- a compromise declaration of the key that signed one of its consents,
  added to the embedded bundle of an ACCEPTED candidate → PENDING (inner
  `E_KEY_COMPROMISED`, RFC-0005 §10.2); the same declaration added only
  to the outer `key_events`, with `alice-w`'s events signed by her new op
  key → VALID, the candidate still ACCEPTED with its result unchanged,
  while the outer `identities` lists the key in `compromised` (outer key
  events never apply to embedded bundles; ADR-0009, confirmation 9);
- an unauthorized rotation chained to `alice-w`'s inception in the outer
  `key_events` → INVALID `E_KEL_AUTHORITY`;
- forms and keys: a founder and an event `actor` that fail W1 →
  `E_SCHEMA` (N1, V1); a `did:warded` `signature.key` on an event →
  `E_SCHEMA`; an event of `alice-w` whose `signature.key` is in the
  RFC-0006 §6.5 list → `E_KEY` (V5);
- a B1 halt of a negotiation bundle carrying `key_events` →
  `key_revocation: "unsupported"`, `identities: null`, `key_basis: null`,
  `key_snapshots: null`;
- limits: outer `key_events` with 256 elements → accepted, 257 →
  `E_SCHEMA`; the deepest legal `warded/0.8` RFC-0004 bundle with key
  events (depth 6) embedded as a candidate (depth 8) → its candidate
  `result` equals its standalone result.

Cross-checks: the Go and the clean-room TypeScript verifiers produce
identical parsed results on every vector, including the order of
`identities`, of each `compromised` list and of `key_basis`; every
embedded candidate result equals its standalone RFC-0004 result,
including bundles with key events; the command `warded-verify keys`
reproduces the expected result of every `keys/` vector.

## Request vector descriptor (M5)

```json
{
  "id": "040-scope-resource-not-granted",
  "description": "RFC-0007 QS: agent-a asks server-g to send to R3, which the leaf does not list (E_SCOPE).",
  "category": "adversarial",
  "invariants": ["NEG-005"],
  "verification_time": "2026-12-10T09:03:00Z",
  "expected": {
    "verdict": "INVALID",
    "error": "E_SCOPE",
    "request_id": null,
    "owner": null,
    "agent": null,
    "server": null,
    "action": null,
    "resource": null,
    "resources": null,
    "args": null,
    "authority": null,
    "delegation_revocation": null,
    "key_revocation": "unsupported",
    "identities": null,
    "key_basis": null,
    "key_freshness": null,
    "key_snapshots": null,
    "agreement": null
  }
}
```

- `category`, `invariants`, `verification_time`: as for agreement vectors.
- `expected`: the exact result object of RFC-0007 §9.2, without `detail`:
  exactly the keys `verdict`, `error`, `request_id`, `owner`, `agent`,
  `server`, `action`, `resource`, `resources`, `args`, `authority`,
  `delegation_revocation`, `key_revocation`, `identities`, `key_basis`,
  `key_freshness`, `key_snapshots` (both as for agreement vectors) and
  `agreement`; `authority`, when set, has exactly the keys `chain` and
  `status_times`; `agreement`, when set, exactly the keys `verdict`,
  `error`, `version_id`, `window` and `key_snapshots` (`null` when there is
  no embedded bundle or its run halted, otherwise the list of the embedded
  run; the top-level `key_snapshots` is that of the run of the request
  bundle only); each `identities`, `key_basis` and
  `key_freshness` element exactly the keys of RFC-0002 §7.5.
- `key_history` and `expected_usage_error` (M6): as for agreement vectors.
  The same supplied key history reaches the embedded RFC-0004 run (RFC-0007
  §8.7).
- Request vectors carry no `fixture` member: a request result has no
  `agreement_id` (RFC-0007 §9.2).

A runner verifies `request-bundle.json` at `verification_time`, with the
supplied key history if any, with `VerifyRequest`, and compares every field
of `expected` exactly (parsed JSON; arrays in order, including `resources`,
`chain`, `status_times`, `identities`, `key_basis`, `key_freshness` and
`key_snapshots`). A result with a missing or extra key (other than
`detail`) is a failure. In addition, each implementation's test suite MUST
check, for every request vector whose `agreement` summary has a non-null
`verdict` (the run reached step 2 of QA and is not INVALID), that verifying
the embedded agreement bundle alone (its canonical bytes, with the RFC-0004
entry point, at the same `verification_time` and with the same supplied key
history) gives the `verdict`, `error`, `version_id`, `window` and
`key_snapshots` of that summary (standalone versus embedded equivalence,
RFC-0007 §8.7). An INVALID result has `agreement: null` (RFC-0007 §9.2),
`E_AGREEMENT` at QA steps 3 and 5 included, so it has no summary to
compare: those vectors are checked through their expected code.

Example `expected` for a VALID request to send to `R1`:

```json
{
  "verdict": "VALID",
  "error": null,
  "request_id": "sha256:…",
  "owner": "did:key:…alice",
  "agent": "did:key:…agent-a",
  "server": "did:key:…server-g",
  "action": "msg.send",
  "resource": "wa:12025550101@s.whatsapp.net",
  "resources": ["wa:12025550101@s.whatsapp.net", "wa:184467440737095@lid"],
  "args": "verified",
  "authority": { "chain": ["sha256:…"], "status_times": ["2026-12-10T09:00:00Z"] },
  "delegation_revocation": "fresh",
  "key_revocation": "unsupported",
  "identities": [],
  "key_basis": [],
  "key_freshness": [],
  "key_snapshots": [],
  "agreement": null
}
```

## Required coverage for M5 (normative)

The vector set MUST contain at least the following. Resource identifiers:
`R1 = "wa:12025550101@s.whatsapp.net"` and `R2 =
"wa:184467440737095@lid"` (two identifiers of `bob`'s chat, as the
warded-mcp profile writes them) and `R3 =
"wa:12025550103@s.whatsapp.net"` (`charlie`'s chat); the verifier gives
them no meaning. `server-g` and `server-h` are two resource servers.

Unless stated otherwise, each `request/` vector is the following baseline
with one change. A one-link chain: a resource delegation from `alice` to
`agent-a` (a root, `delegate: 0`) with `actions: ["msg.read",
"msg.send"]`, `servers: [server-g]`, `resources: [R1, R2]`, a window of
one hour from `2026-12-10T09:00:00Z`, and `revocation: {"check":
"status", "max_age": 3600}`, with one `alice` status listing it as active,
issued at `2026-12-10T09:00:00Z`. A request by `agent-a` to `server-g`,
action `msg.send`, resource `R1`, an `args` digest whose arguments object
`{"salt": …, "text": …}` is disclosed in the bundle, `issued_at`
`2026-12-10T09:02:00Z` and `expires_at` 300 seconds later, verified at
`2026-12-10T09:03:00Z` → VALID, the result of the example above. Each item
is one vector unless it lists several.

Valid baselines (`request/`):

- the baseline → VALID;
- a request without `resource` (action `msg.read`, a set operation) →
  VALID, `resource: null`, `resources` the leaf's list in the order of its
  bytes (a second vector whose leaf lists `[R2, R1]` →
  `resources: [R2, R1]`);
- a request without `args` → VALID, `args: "none"`; a request with `args`
  whose object is not disclosed → VALID, `args: "undisclosed"`;
- a `check=none` link (window of 86400 s) → VALID,
  `delegation_revocation: "unchecked"`, `status_times: [null]`;
- a two-link chain `alice → agent-b → agent-a` (root `delegate: 1`,
  `resources: [R1, R2, R3]`; leaf `resources: [R1]`, `servers` and
  `actions` narrowed) → VALID, `authority.chain` from root to leaf,
  `resources: [R1]`;
- unused elements of both kinds beside the chain (a consent delegation
  and another resource delegation, valid, each listed active by a fresh
  status) → VALID, with exactly the baseline's result (the request is
  unchanged);
- one `alice` status listing both a consent delegation and the resource
  delegation as active → VALID;
- a `server` that is a `did:warded`, granted in `servers` → VALID (syntax
  only; no key events needed for it);
- a resource identifier with a scheme of 16 characters and a value of
  256 bytes containing a further `:` → VALID (granted and requested);
- **fixed request id**: a vector whose description quotes the complete
  request payload, its `request_id`, the arguments object and its digest.
  Any change to `warded/v1/request-id`, `warded/v1/request-args`, or
  canonicalization breaks it.

Request (`request/`; Q1–Q5):

- `E_SCHEMA` (Q1), one vector each: an unknown member; each required
  member missing; a wrong `type`; `spec` `"warded/0.6"` and
  `"warded/0.9"` inside a `warded/0.8` request bundle (not a halt;
  `"warded/0.7"` is in "Required coverage for M6 continuity"); an
  `issuer` and a `signature.key` that are `did:warded`; `action`
  `"agreement"`, `"agreement.consent"` and `"agreement.x"`; an action
  with a trailing `\n` and one with an uppercase letter; a `resource`
  with an uppercase scheme, a scheme of 17 characters, an empty value, a
  space, a value of 257 bytes, a non-ASCII character and no colon;
  `args`, `authority` and `agreement` that are not hashrefs; a `nonce`
  decoding to 15 and to 65 bytes; a lifetime of 0 s, of −1 s and of
  301 s; a `signed_at` member; a `null` value;
- accepted bounds: a `nonce` of 16 and of 64 bytes, a lifetime of 1 s and
  of 300 s (each verified within its lifetime) → VALID;
- Q2: an `issuer` whose key is in the RFC-0006 §6.5 list → `E_KEY`;
  `signature.key` different from `issuer` → `E_SIGNER_MISMATCH`;
- Q3: `signature.alg` `"X"` → INDETERMINATE `E_UNSUPPORTED_ALG` with
  every other step run and every request field set; the same with
  `resource: R3` → INVALID `E_SCOPE`;
- Q4: `S = L` and an 85-character `value` → `E_SIGNATURE_ENCODING`; a
  request signed with the tag `warded/v1/delegation`, one signed with
  `warded/v1/consent`, and a payload changed after signing →
  `E_SIGNATURE`;
- Q5: a disclosed arguments object whose `text` differs by one byte from
  the one digested → `E_REQUEST_ARGS`; an object digested under another
  tag → `E_REQUEST_ARGS`; the same object with its members in another
  order → VALID (the digest is over the canonical form); a disclosed
  object while the request has no `args` → `E_SCHEMA`; a bundle
  `agreement` while the request has no `agreement` → `E_SCHEMA`;
- arguments objects are not protocol objects (RFC-0007 §3), one vector
  each, each disclosed with its matching digest → VALID, `args:
  "verified"`: an object with a member whose value is `null`; the empty
  object `{}`; an object holding nested arrays with repeated elements
  (for example `[1, 1, [2, 2]]`).

Bundle (`request/`; QB1, QB2):

- bundle `spec` `"warded/0.9"` with arbitrary content, and bundles with
  `spec` `"warded/0.6"` and `"warded/0.7"` → halt `E_UNSUPPORTED_SPEC`:
  every field `null` except `key_revocation: "unsupported"` (RFC-0007
  §9.2);
- a `spec` that is not a string, and a top-level array → `E_SCHEMA`;
- a wrong `type`, a missing `type`, an unknown member, a missing
  `request`, a `request` that is an array (in a `warded/0.8` bundle, so
  that QB2 runs), a missing `delegations`, `delegations` with 9 elements,
  not an array or `null`, `revocations` with 33 elements or that is an
  object, `key_events` with 257 elements or that is `null`, `args` that is
  an array, `agreement` that is a string → `E_SCHEMA`;
- `delegations: []` → INDETERMINATE `E_AUTHORITY_MISSING` with
  `request_id`, `agent`, `server`, `action`, `resource`, `args`,
  `identities: []`, `key_basis: []`, `key_freshness: []` and
  `key_snapshots: []` set, and `owner`, `resources`, `authority`,
  `delegation_revocation` and `agreement` `null`.

Kinds, chain and scope (`request/`; C10–C12, QS):

- `authority` naming a delegation absent from the bundle, and a leaf
  whose parent is absent → INDETERMINATE `E_AUTHORITY_MISSING`, `owner`
  and `resources` `null`;
- 8 links, all present → VALID; 8 present links whose top link still has
  a `parent` (the ninth link is absent, since `delegations` holds at most
  8) → `E_AUTHORITY_CHAIN` (RFC-0003 C10, which fails at the eighth link
  without looking that parent up, not `E_AUTHORITY_MISSING`); 9
  delegations in the bundle are `E_SCHEMA` (QB2, under "Bundle" above);
- a consent delegation as the leaf (`roles`, `counterparties`, and
  `actions: ["msg.send"]`, which D1 allows on a consent delegation) →
  `E_SCOPE`;
- a resource root with a consent child, and a consent root with a
  resource child, each used as the request's chain → `E_AMPLIFICATION`;
- one vector per attenuation clause of a resource chain →
  `E_AMPLIFICATION`: child `servers` not a subset; child `resources` not
  a subset; child `actions` not a subset; child without `agreements`
  under a bound parent; child `counterparties` not a subset; child
  `delegate` not smaller; child window later;
- shape → `E_AUTHORITY_CHAIN`: the request signed by `agent-b`, which is
  not the leaf's audience; a link whose issuer is not its parent's
  audience;
- a root issued by `mallory` to `agent-a` → VALID with `owner` `mallory`:
  VerifyRequest names the owner, and the server, or any other relying
  party, refuses an owner it does not recognize (RFC-0007 §11.2, §11.9).
  The refusal is outside VerifyRequest, so no vector expects it; the
  gateway's tests and the `--owner` option of the command-line tools
  (ADR-0010) cover it with this vector's bundle, pinned to `alice`;
- a leaf with `actions: ["msg.read", "msg.send"]` and `resources: [R1,
  R3]` and a request to send to `R3` → VALID: a delegation authorizes each
  of its actions on each of its resources (RFC-0003 §7.8);
- scope → `E_SCOPE`: `server` `server-h`; `action` `"msg.delete"`;
  `resource` `R3`; `resource` `"wa:12025550101@S.whatsapp.net"` (`R1` with
  one letter of its value in upper case; no case folding); `R2` requested
  under a leaf that lists only `R1` (aliases are distinct identifiers); a
  request naming an `agreement` under an unbound leaf; a request without
  `agreement` under a bound leaf; a request naming a version that the
  bound leaf does not list.

Revocation and the single revoke (`request/`, `agreement/`; C14):

- the leaf revoked by `alice` → `E_REVOKED`; the revoking status before
  and after the status that lists the leaf as active (two vectors, same
  result);
- the leaf listed in `revoked` by a status of `bob` → no effect (VALID);
- in a two-link chain, the root revoked by `alice` → `E_REVOKED`; the leaf
  revoked by `agent-b` → `E_REVOKED`;
- retroactivity: a revoking status whose `issued_at` is after the
  request's `issued_at` and after `verification_time` → `E_REVOKED`;
- the omission attack (M2 "R1"): the bundle holds only a later `alice`
  status that omits the leaf from both lists (the baseline's status, which
  lists the leaf as active, is withheld), and no status revokes it, so the
  leaf is in no fresh `active` list → `E_REVOCATION_STALE`;
- **the single revoke** (MVP steps 12–13, ADR-0010 MD3): one `alice`
  status revoking both a consent delegation of `agent-a` and the resource
  delegation of `agent-a`. With it, the request bundle → INVALID
  `E_REVOKED` (a `request/` vector), and an agreement bundle whose
  `alice` consent was signed by `agent-a` under that consent delegation →
  INVALID `E_REVOKED` (an `agreement/` vector); without it, both are
  VALID (two baseline vectors). The descriptions name the shared status.

Time (`request/`; QT):

- `verification_time` equal to `issued_at − 60 s` → VALID; `issued_at −
  61 s` → `E_REQUEST_NOT_YET_VALID`;
- `verification_time` equal to `expires_at − 1 s` → VALID; equal to
  `expires_at` → `E_REQUEST_EXPIRED` with `authority` and
  `delegation_revocation` set (both parts of QT run);
- the request expired and the leaf expired → `E_REQUEST_EXPIRED`,
  `authority: null`; the request within its lifetime and the leaf not yet
  valid, expired, or stale → `E_AUTHORITY_NOT_YET_VALID`,
  `E_AUTHORITY_EXPIRED`, `E_REVOCATION_STALE`, each with `owner` and
  `resources` set and `authority: null`;
- with `max_age` 60: a status with `issued_at == at − max_age` → VALID;
  one second earlier → `E_REVOCATION_STALE`;
- the same INVALID bundle verified at two `verification_time` values,
  one within and one after the request's lifetime → identical results.

Agreement binding (`request/`; QA). Unless stated otherwise, the leaf
adds `agreements: [V]` and `counterparties: [bob]`, the request names
`agreement: V`, and the bundle's `agreement` is the RFC-0004 bundle of
`V`, an agreement between `alice` and `bob` with self-signed consents,
VALID and within its validity period at `verification_time`:

- the bound baseline → VALID, `agreement: {"verdict": "VALID", "error":
  null, "version_id": V, "window": "WITHIN_VALIDITY", "key_snapshots":
  []}`;
- no embedded bundle → INDETERMINATE `E_AGREEMENT_UNCONFIRMED`,
  `agreement` with five `null` values;
- the embedded bundle INVALID (a consent with a bad signature) → INVALID
  `E_AGREEMENT`;
- the embedded bundle of another version `V'` → `E_AGREEMENT`;
- an agreement between `bob` and `charlie` (the owner is not a
  participant), and one between `alice` and `charlie` (the counterparty is
  not a participant) → `E_AGREEMENT` (two vectors);
- the embedded bundle INDETERMINATE (`bob`'s consent missing), and VALID
  with `window` `BEFORE_VALIDITY` or `AFTER_VALIDITY` → INDETERMINATE
  `E_AGREEMENT_UNCONFIRMED`, the summary copied from the embedded result
  (three vectors);
- the embedded bundle INDETERMINATE `E_REVOCATION_STALE` (`alice`'s
  consent signed by `agent-a` under a consent delegation whose only
  status is older than its `max_age` at `verification_time`) →
  INDETERMINATE `E_AGREEMENT_UNCONFIRMED`, the summary copied;
- an embedded bundle with `spec` `"warded/0.9"` → INDETERMINATE
  `E_AGREEMENT_UNCONFIRMED`, `agreement: {"verdict": "INDETERMINATE",
  "error": "E_UNSUPPORTED_SPEC", "version_id": null, "window": null,
  "key_snapshots": null}`;
- order: the embedded bundle of another version and outside its validity
  period → `E_AGREEMENT` (a failure is decided before any note that
  depends on `at`);
- order within QA (step 5 runs on every embedded run that is neither
  INVALID nor halted at RFC-0004 B1, INDETERMINATE ones included): the
  embedded bundle of another version `V'` without `bob`'s consent
  (INDETERMINATE `E_CONSENT_MISSING` alone), and an agreement between
  `alice` and `charlie`, named by the leaf and the request, whose embedded
  bundle lacks `charlie`'s consent (the counterparty `bob` is not a
  participant) → `E_AGREEMENT` (two vectors);
- a run halted at RFC-0004 A7.1 (`E_LINEAGE_MISSING`, `version_id` set)
  goes on to steps 5 and 6: the leaf and the request bound to a version 2
  `V2` of `V`, and the bundle of `V2` with both consents but no `lineage`
  embedded → INDETERMINATE `E_AGREEMENT_UNCONFIRMED`, `agreement:
  {"verdict": "INDETERMINATE", "error": "E_LINEAGE_MISSING", "version_id":
  V2, "window": null, "key_snapshots": null}` (the summary copied; the run
  halted); the same embedded bundle
  under the bound baseline, which names `V` → `E_AGREEMENT`;
- independence of the two runs: `alice`'s consent in `V` signed by
  `agent-a` under a consent delegation; a status revoking only that
  consent delegation, in the request bundle only → VALID; the same status
  also in the embedded bundle → `E_AGREEMENT` (embedded INVALID
  `E_REVOKED`);
- leaf `resources: [R1, R2]` and a request for `R1` under the binding,
  and the same request for `R3` → `E_SCOPE` (a binding never widens).

`did:warded` owners (`request/`; K1–K9, D9, S8). `alice-w` as in "Required
coverage for M2b", her key events in the request bundle:

- the root and the status signed by `alice-op-1` → VALID,
  `key_revocation: "unchecked"`, `identities` reporting `alice-w`,
  `key_basis: []` (current keys are not listed);
- after a soft rotation to `alice-op-2`: the root signed by `alice-op-1`
  and the status by `alice-op-2` → VALID, `key_basis` listing
  `alice-op-1` as `"superseded"`;
- after a soft rotation to `alice-op-2`: a root and a status listing it
  as active, both signed by `alice-op-1` and both dated after the
  rotation → VALID, `key_basis` listing `alice-op-1` as `"superseded"`.
  A retired key that was never declared compromised keeps minting
  authority that counts; the description says so and points to the
  server's storage rule (RFC-0007 §11.1, §13);
- after a hard rotation to `alice-op-2` that declares `alice-op-1`, the
  root signed by `alice-op-1` and the status by `alice-op-2` →
  INDETERMINATE `E_KEY_COMPROMISED`, `owner: null` (C10, recorded at D9);
  the same with the root sealed in that rotation → VALID, `key_basis`
  listing `alice-op-1` as `"sealed"`;
- the key events absent → INDETERMINATE `E_KEL_MISSING`;
- an unauthorized rotation chained to `alice-w`'s inception → INVALID
  `E_KEL_AUTHORITY`, `key_revocation: "unsupported"`;
- the leaf expired, with a `did:warded` owner → INDETERMINATE
  `E_AUTHORITY_EXPIRED`, `key_revocation: "unsupported"` (the chain was
  not counted);
- a bound request whose counterparty is `bob-w`, with `bob-w`'s key events
  in the request bundle but not in the embedded bundle → INDETERMINATE
  `E_AGREEMENT_UNCONFIRMED` (the request bundle's key events never apply
  to the embedded bundle; RFC-0007 §5.1).

`did:warded` owners held by a gateway (`request/`; warded-mcp M5.1, added
under `warded/0.7` with no rule change). The shapes that a gateway
produces when it holds and rotates the owner, each with the root of the
first item above (signed by `alice-op-1`) and its request:

- a rotation 1 that keeps `alice-op-1` as its op key, the root and its
  status signed by `alice-op-1` → VALID, `key_basis: []` (the kept key is
  current), `identities` reporting sequence 1 and `compromised: []`;
- a soft rotation 1 to `alice-op-2`; a status S1 signed by `alice-op-2`
  that lists the root in `revoked`; a hard rotation 2 to `alice-op-3`
  that declares `alice-op-1` and `alice-op-2` and seals the root and S1;
  a status signed by `alice-op-3` that lists the root as active → INVALID
  `E_REVOKED` (S1 is judged ok, so its `revoked` list counts in full; the
  request twin of the agreement vector `kel-revoking-status-sealed`);
- the same with only the root sealed → VALID, `key_basis` listing
  `alice-op-1` as `"sealed"`: S1 is not judged ok, so it revokes only the
  delegations that `alice-op-2` signed (RFC-0002 §7.4), and the
  revocation of the root stops applying. After a hard rotation the owner
  seals, or re-signs with a key that counts, every status of a declared
  key that revokes a delegation signed by another key (RFC-0002 §7.4);
- a hard rotation 1 to `alice-op-2` that declares `alice-op-1` and seals
  the root; a status signed by `alice-op-2` that lists the root as active;
  an unsealed status signed by `alice-op-1` that lists the root in
  `revoked` → INVALID `E_REVOKED` (a declared key still revokes what it
  signed; the request twin of the agreement vector
  `kel-declared-key-revokes-own`).

Every code (`request/`): at least one vector for each code of RFC-0007
§10 at each step listed there, in addition to the items above; in
particular `E_DUPLICATE_DELEGATION` (D4), `E_DUPLICATE_REVOCATION` (S3),
`E_DUPLICATE_KEY_EVENT` (K3), `E_KEL` (K7 and K9), `E_KEL_AUTHORITY`,
`E_UNSUPPORTED_KEY_EVENT` (K1), `E_KEY_UNKNOWN` (S8 and C10),
`E_KEL_DUPLICITY` (C10), `E_VALIDITY` (D3), `E_KEY` (D2, D5, S2, S4),
`E_SIGNER_MISMATCH` (D5, S4), `E_SIGNATURE_ENCODING` (K5, D7, S6),
`E_SIGNATURE` (K6, D8, S7) and `E_UNSUPPORTED_ALG` (K4, D6, S5) inside a
request bundle. What M6 adds to that table (the steps CP1 to CP7,
`E_KEY_STATE_STALE`, `E_KEY_STATE_CONFLICT` and `E_KEY_SNAPSHOT_CONFLICT`)
is covered by the `request/` vectors of the M6 lists below. Two of the
others explicitly:

- a link of the chain with `alg: "X"` → INDETERMINATE `E_UNSUPPORTED_ALG`
  (noted at D6), the chain not resolved: `owner`, `resources`,
  `authority`, `delegation_revocation` and `agreement` `null`, the request
  fields set;
- a request `server` that fails the syntax rules of RFC-0002 §3.3 (for
  example a `did:key` whose decoded bytes do not start with `0xED 0x01`,
  RFC-0002 §3.1 rule 3) → `E_SCHEMA` (Q1).

Order of codes (`request/`):

- a disclosed arguments mismatch and `resource: R3` → `E_REQUEST_ARGS`
  (Q5 before QS);
- a disclosed arguments mismatch and an embedded `agreement` that the
  request does not name → `E_SCHEMA` (Q5 step 1 before step 2);
- a delegation with a bad signature and `resource: R3` → `E_SIGNATURE`
  (D8 before QS);
- a missing link and a bad request signature → `E_SIGNATURE`;
- an amplifying leaf and `resource: R3` → `E_AMPLIFICATION` (C12 before
  QS);
- `resource: R3` and a revoked leaf → `E_SCOPE` (QS before C14);
- a revoked leaf and an embedded agreement of another version →
  `E_REVOKED` (C14 before QA);
- a request with `alg: "X"` and a missing link → `E_UNSUPPORTED_ALG`
  (the first note: Q3 before C10);
- an expired request and a stale status → `E_REQUEST_EXPIRED` (QT1
  before QT2);
- two delegations failing differently, in both array orders → the code
  of the first in array order.

Kinds in agreement bundles (`agreement/`; D1, C12, C13):

- an otherwise valid M2 bundle with an unused, valid resource delegation
  and a status listing it as active → VALID with the same `authority` as
  without it;
- `E_SCHEMA` at D1, one vector each: `servers` without `resources`;
  `resources` without `servers`; a resource delegation with `roles`, with
  `commitments`, with the action `agreement.consent`, with the action
  `agreement`; `agreements` without `counterparties`; `counterparties`
  without `agreements`; two `counterparties`; a consent delegation
  without `roles`; an empty `servers` and an empty `resources`; 9
  `servers`; 65 `resources`; a duplicate server; a duplicate resource;
  each invalid resource identifier listed for requests above; a `servers`
  entry failing the syntax rules of RFC-0002 §3.3;
- accepted: 8 `servers` and 64 `resources`; a `did:warded` server; a
  `did:key` server whose key is in the RFC-0006 §6.5 list (`servers` are
  checked for syntax only);
- a resource delegation with `check=none` and a window of 86401 s →
  `E_VALIDITY` (D3 applies to both kinds);
- a consent signed under a one-link resource delegation from the
  participant (the leaf has `servers`) → `E_SCOPE` (C13);
- a consent leaf under a resource root, and a resource leaf under a
  consent root → `E_AMPLIFICATION` (C12);
- the single revoke, as above.

Negotiations (`negotiation/`): an embedded bundle carrying an unused
resource delegation → its candidate `result` equals its standalone
result (VALID).

Limits and P1 (`request/`):

- 8 delegations, 32 statuses and 256 key events → accepted; the
  corresponding 9, 33 and 257 → `E_SCHEMA` (above);
- the deepest legal `warded/0.8` request bundle, through `key_events`
  (depth 6) → VALID;
- an `args` object of depth 31 (the bundle reaches depth 32), with its
  matching digest → VALID; of depth 32 → INVALID `E_DEPTH`;
- an embedded `warded/0.9` element of depth 32 as the `agreement` member
  (the request bundle reaches depth 33) → INVALID `E_DEPTH`, although the
  same element verified alone is INDETERMINATE `E_UNSUPPORTED_SPEC`
  (RFC-0007 §5.3);
- the deepest legal `warded/0.8` RFC-0004 bundle with key events (depth 6)
  embedded as the `agreement` member (depth 7) → its `agreement` summary
  equals the corresponding fields of its standalone result;
- P1 before QB1: a bundle declaring `"warded/0.9"` that contains `1e3` →
  `E_NUMBER`; the other P1 codes on a request bundle: `E_SIZE`, `E_UTF8`,
  `E_JSON`, `E_STRING` and `E_DUPLICATE_KEY`, the last one also inside
  `args`.

Result population (`request/`), each asserted by a vector above or a
dedicated one: on INVALID and on a halt, every field other than `verdict`
and `error` is `null`, except `key_revocation: "unsupported"`; on
INDETERMINATE with an unresolved chain, the request fields, `identities`,
`key_basis`, `key_freshness` and `key_snapshots` are set and `owner`,
`resources`, `authority`, `delegation_revocation` and `agreement` are
`null`; on INDETERMINATE with a resolved but uncounted chain, `owner` and
`resources` are set and `authority` and `delegation_revocation` are `null`.

Permutation twins: at least four `request/` vectors repeated with
`delegations`, `revocations` and `key_events` shuffled, including a
two-link chain, a `did:warded` owner and a bound request, with identical
expected results.

Single use is not covered: a verifier holds no state, so replay is tested
by each server's test suite (RFC-0007 §12.3).

Cross-checks: the Go and the clean-room TypeScript verifiers produce
identical parsed results on every vector; the commands `warded-verify
verify-request` and `cli.ts verify-request` reproduce the expected
result of every `request/` vector; every `agreement` summary equals the
corresponding fields of the standalone RFC-0004 result of its embedded
bundle (above).

## Continuity fixtures

`continuity/warded-0.7/` holds the frozen `warded/0.7` agreement objects
that RFC-0004 §4.1.1 S5 requires: the canonical bytes of agreement objects
of the committed `warded/0.7` vectors, copied byte for byte and **never
re-minted**, since re-minting would change their `version_id` and with it
the `agreement_id` that a carry-forward keeps. They are inputs of the
generator, never its output: the generator reads them, checks them
against `manifest.json`, stops if any byte differs, and builds every
continuity vector on their exact bytes. A later protocol version adds,
beside this directory, the directory of the value that it supersedes
(`warded/0.9` would add `continuity/warded-0.8/`, with frozen
`warded/0.8` agreement objects) and lists it in `index.json`; no
directory is ever changed or removed.

| Fixture | Files | Source (`warded/0.7` vector, member) | Object |
|---|---|---|---|
| F1 | `F1-agreement.json` | `agreement/001-valid-two-party`, `agreement` | version 1 between `alice` (resource-owner) and `bob` (counterparty), two `did:key` actors |
| F2 | `F2-agreement.json` | `agreement/310-amend-version-2`, `agreement` | version 2 of F1 (`base` vid(F1)); the source's `lineage[0]` is F1, byte for byte |
| F3 | `F3-agreement.json`, `F3-key-events.json` | `agreement/392-kel-all-warded`, `agreement` and `key_events` | version 1 between `alice-w` and `bob-w`, two `did:warded` actors, with their inceptions |
| F4 | `F4-agreement.json` | `agreement/378-lineage-element-resolves`, `lineage[0]` | version 1 carrying `resolves` |
| F5 | `F5-agreement.json` | `agreement/376-lineage-element-consent-rule-majority`, `lineage[0]` | version 1 whose `consent.rule` is `"majority"` |

The sources are the vectors of commit `a8f89c2` (`source_commit` gives it
in full); their bytes did not change before the `warded/0.8` re-mint.

`manifest.json` has the members:

- `spec`: the `spec` value of every fixture of the directory
  (`"warded/0.7"`);
- `description`: free text;
- `source_commit`: the commit of the vectors that the fixtures were copied
  from;
- `hash_tag`: `"warded/v1/agreement-version"`, the tag of `version_id`
  (RFC-0004 §5, RFC-0006 §5);
- `fixtures`: one object per fixture, with `name` (`"F1"` to `"F5"`),
  `file` (relative to the directory), `sha256` (the lowercase hex SHA-256
  of the file's bytes), `version_id` (`"sha256:"` followed by the hex
  SHA-256 of `hash_tag`, a 0x00 byte and the file's bytes: the file holds
  the canonical form, so this is the object's `version_id`),
  `agreement_id` (the value recorded for the object in the expected
  result of its source vector, equal to `version_id` for a version 1),
  `version` (the object's `version` member), `source` (the source vector),
  `member` (where the object sits in the source bundle) and, for F3 only,
  `key_events`: `{file, sha256, member}` for the key events of the same
  source bundle, which the fixture's actors need.

When the fixtures were created, a one-time check confirmed, against the
`warded/0.7` vectors, that each fixture is byte for byte the canonical
form of its source member (and F3's key events those of its source
bundle), and that each manifest `version_id` and `agreement_id` equals the
value in the expected result of its source vector (the `version_id` of F1
to F3, and the entry of `lineage` for F4 and F5), like the re-mint diff
above. It cannot be repeated on the re-minted tree, whose sources now
carry `"warded/0.8"`; the checks below repeat everything that does not
depend on them.

Every conformance runner MUST, for each directory listed under
`continuity` in `index.json` (`interop/conformance.mjs` does all of the
following, with both command-line tools):

1. read `manifest.json`, and check that `hash_tag` is
   `"warded/v1/agreement-version"` and that `fixtures` is not empty;
2. for each fixture, check the SHA-256 of the file's bytes against
   `sha256`; recompute `version_id` from `hash_tag` and those bytes; check
   that the object's `spec` and `version` are the manifest's, and that
   `agreement_id` equals `version_id` when `version` is 1; check that the
   `canonicalize` command of each implementation reproduces the file's
   bytes exactly; and for F3, check the SHA-256 of its key events file and
   that it holds a JSON array;
3. for each vector whose descriptor has a `fixture` member, check that the
   fixture exists and that the expected result carries its `agreement_id`
   (an agreement vector: `expected.agreement_id`; a negotiation vector:
   the `agreement_id` of a candidate or of a conflict subject);
4. check that every VALID `agreement/` vector named `NNN-cont-…` whose
   expected `lineage` is not empty has a `fixture` member.

The fixtures need no new entry point, command or verifier input: they are
read as bytes, canonicalized with the existing `canonicalize` command and
hashed with SHA-256, and the vectors that carry them are verified like
any other vector. An implementation's vector runner needs no change other
than ignoring the `fixture` member of descriptors and the `continuity`
member of `index.json`.

## Required coverage for M6 continuity (normative)

M6 continuity adds no category, no result key and no error code
(ADR-0011). The vector set MUST contain at least the following, all
produced by the generator over the fixtures above and reproduced by both
implementations, besides the `warded/0.7` items that the earlier lists
gain as at every bump (the bundle, delegation and status of "Required
coverage for M2", "Spec and identifiers"; the M3 halt, smuggling variant
and event schema; the M5 bundle halt). Unless stated otherwise, agreement
vectors are `warded/0.8` bundles verified inside the validity period, and
`CF` is the carry-forward of F1: a `warded/0.8` version 2 with `base`
vid(F1) and `lineage: [F1]` (F1's bytes unchanged), a fresh nonce,
`created_at` `2026-12-08T11:30:00Z`, the participants, commitments and
validity of F1, and new self-signed `warded/0.8` consents of `alice` and
`bob` with `agreement_id` vid(F1). A vector whose bundle carries a fixture
and whose expected result has that fixture's `agreement_id` names it in
`fixture`: an identifier minted under `warded/0.7` survives the bump.
Each item is one vector unless it lists several.

Carry-forwards (`agreement/`; RFC-0004 §4.1, A1, A7.2, §10.2), each VALID:

- CF → `agreement_id` vid(F1), `lineage: [vid(F1)]`;
- a version 3 over `[F1, F2]` (`base` vid(F2)) → `agreement_id`
  vid(F1), `lineage` of two ids;
- CF narrowing `bob`'s commitment, adding `charlie` with a commitment and
  extending the validity, consented to by all three → `agreement_id`
  vid(F1);
- a version 3 over `[F1, CF]`: labels `"warded/0.7"`, `"warded/0.8"`,
  then `"warded/0.8"` for the agreement, ranks never decreasing →
  `agreement_id` vid(F1);
- a version 2 over `[F3]` whose `key_events` are F3's, unchanged (key
  events carry no `spec`), with the consents of `alice-w` and `bob-w`
  signed by the op keys of their inceptions → `agreement_id` vid(F3), the
  same `did:warded` identifiers, two reports at sequence 0; the same after
  `alice-w`'s hard rotation 1, appended to F3's key events, which declares
  `alice-op-1` compromised, her consent signed by `alice-op-2` → her report
  at sequence 1 with `compromised` listing `alice-op-1` (two vectors);
- a version 2 over `[F4]` that does not restate `resolves` →
  `agreement_id` vid(F4): the `resolves` of a lineage element has no
  effect (A7, closing paragraph);
- a version 2 over `[F5]` whose `consent.rule` is `"unanimous"` →
  `agreement_id` vid(F5): A8 does not apply to lineage elements;
- version 32 over the longest legal lineage, F1 and F2 then versions 3 to
  31 under `warded/0.8`, each a carry-forward of the previous one →
  `agreement_id` vid(F1), a `lineage` of 31 ids;
- a `warded/0.8` version 1 whose `depends_on` names F4's `agreement_id` →
  `depends_on` echoed, `dependency_check: "unsupported"` (an identifier,
  never evaluated, whatever the version that minted it; no `fixture`).

Delegated consent to a carry-forward (`agreement/`; RFC-0003 §7.3, C13):

- CF with `alice`'s consent signed by `agent-a` under a one-link chain
  whose root lists `agreements: [vid(CF)]`, with a fresh status → VALID,
  one `authority` entry;
- the same with a root listing `agreements: [vid(F1)]` only → `E_SCOPE`
  (a grant scoped to the `warded/0.7` version does not reach its
  carry-forward); with a root listing `counterparties: [bob]` and no
  `agreements` → `E_SCOPE` (a version 2 or later needs a root
  `agreements` caveat with its exact `version_id`) (two vectors).

Lineage elements (`agreement/`; RFC-0004 §4.1, A7.2: A1 in continuity
mode, then A2–A5), each a version 2 whose only lineage element is F1
changed as stated, its `base` the vid of the changed element:

- `spec` `"warded/0.9"` (a later value), `"warded/0.70"`, `"Warded/0.7"`,
  `"warded/0.7 "` (a trailing space), the number `7`, and no `spec` →
  `E_SCHEMA` (six vectors);
- labelled `"warded/0.7"`: with an unknown member → `E_SCHEMA` (the
  current schema applies whatever the label); `alice` listed twice →
  `E_DUPLICATE_PARTICIPANT`; an actor whose key encoding RFC-0002 §3
  rejects → `E_KEY`; a commitment attributed to `charlie`, not a
  participant → `E_UNKNOWN_PARTICIPANT`; `not_after` equal to
  `not_before` → `E_VALIDITY` (five vectors).

Label order and hash binding (`agreement/`; A7.2, A7.3):

- a version 3 over `[W1, W2]`, `W1` a `warded/0.8` version 1 and `W2` its
  version 2 labelled `"warded/0.7"` (both pass A1 in continuity mode) →
  `E_LINEAGE` (ranks 1 then 0: labels never decrease along a lineage);
  the same with `charlie` in `W1` and `W2` and a version 3 that drops him
  → `E_LINEAGE`, not `E_PARTICIPANT_DROPPED` (A7.2 before A7.4) (two
  vectors);
- a version 3 whose `L[0]` is F1 relabelled `"warded/0.9"` and whose
  `L[1]`, a `warded/0.8` next version of it, has `version: 3` →
  `E_SCHEMA`: `L[0]` is checked completely before `L[1]`;
- CF's bundle with its lineage element replaced by F1 relabelled
  `"warded/0.8"` (otherwise F1's bytes) → `E_LINEAGE`: the label is
  hash-bound (A7.3), so a lineage element cannot be re-minted under
  another value.

What continuity does not cover (`agreement/`; RFC-0004 §4.1, §14.1):

- a `warded/0.8` bundle whose agreement is F1 itself, with `warded/0.8`
  consents of `alice` and `bob` to vid(F1) → `E_SCHEMA` (A1 in current
  mode);
- F1's original `warded/0.7` bundle, byte for byte the bundle of
  `agreement/001-valid-two-party` under `warded/0.7` (VALID then) →
  INDETERMINATE `E_UNSUPPORTED_SPEC`, every other field as for any B1
  halt (a `warded/0.7` record is reproduced with the `warded/0.7`
  verifier, or carried forward);
- CF's bundle carrying F1's original `warded/0.7` consents instead of new
  ones → `E_SCHEMA` (C1: consents are never carried forward); CF's bundle
  whose `warded/0.8` consents name vid(F1) → `E_WRONG_AGREEMENT` (C2)
  (two vectors);
- CF with `alice`'s delegated consent (above) whose delegation is
  relabelled `"warded/0.7"`, re-signed and named by the consent and the
  status → `E_SCHEMA` (D1: delegations are re-issued);
- a version 2 of F1 that replaces `bob` by `charlie` →
  `E_PARTICIPANT_DROPPED` (A7.4);
- CF's bundle without `lineage` → INDETERMINATE `E_LINEAGE_MISSING`
  (`version_id` vid(CF), everything else `null`);
- a version 2 of F1 whose `depends_on` names its own `agreement_id`,
  vid(F1), and one whose `depends_on` names F4 pinned at vid(F1), an
  element of its own lineage → `E_DEPENDENCY` (A7.5; two vectors).

Negotiations (`negotiation/`; RFC-0005 §9.8.1, §10.1, §10.4.2). Unless
stated otherwise, `alice` and `bob` join a `warded/0.8` negotiation and
each agreement is embedded in its own bundle:

- `bob` proposes vid(F1), embedded in F1's original `warded/0.7` bundle →
  outer VALID, UNDER_DISCUSSION; the candidate PENDING with inner
  INDETERMINATE `E_UNSUPPORTED_SPEC` (B1), and `participants` [alice,
  bob], `version: 1` and `agreement_id` vid(F1), which `Structure` reads
  in continuity mode; the same plus `alice`'s `reject` of the proposal →
  the candidate REJECTED, outer NO_AGREEMENT; the first of these with
  `"warded/0.8"` as the `spec` of F1's bundle, which has nothing else
  changed → the candidate still PENDING with the same `participants`,
  `version` and `agreement_id`, its inner result INVALID `E_SCHEMA`: its
  run passes B1 and fails at A1 (three vectors);
- a genesis whose `origin` lists vid(F1), and `bob` proposing CF, fully
  consented → outer RESOLVED; CF ACCEPTED, inner VALID, `version: 2`,
  `agreement_id` vid(F1), `amends_origin: true`; the same with `bob`'s
  `join` labelled `"warded/0.7"` (re-signed) → INVALID `E_SCHEMA` (events
  are re-issued, never carried forward) (two vectors);
- `bob` declares a conflict over vid(F1) and vid(F4), each embedded in a
  `warded/0.7` bundle → outer VALID, OPEN; subjects with `agreement_id`
  vid(F1) and vid(F4), `affected` [alice, bob], the conflict UNRESOLVED;
  the same plus `alice`'s proposal of a `warded/0.8` version 1 whose
  `resolves` names the conflict's key with outcome `"exception"`, fully
  consented → the conflict RESOLVED by it; the same plus, instead, CF and
  a `warded/0.8` version 1 whose `resolves` names the key with outcome
  `"amendment"` and `instruments: [vid(CF)]`, both fully consented → F1's
  `later_versions` [vid(CF)], the conflict RESOLVED by the second (three
  vectors);
- the conflict above plus `alice`'s proposal of a `warded/0.7` version 1
  whose `resolves` names the key with outcome `"exception"`, in its
  `warded/0.7` bundle with both consents → the candidate PENDING with
  `participants` and `agreement_id` set, but its `resolves` is not read:
  `resolutions: []`, the conflict UNRESOLVED (RFC-0005 §10.4.2 reads the
  `resolves` of `"warded/0.8"` agreements only);
- `bob` proposes `W2`, a version 2 labelled `"warded/0.7"` over a lineage
  element `W1` labelled `"warded/0.8"`, in a `warded/0.7` bundle → the
  candidate PENDING, `participants` [alice, bob], `version: 2`,
  `agreement_id: null` (the final rank check of A7.2 fails);
- a conflict over vid(F1) and a `warded/0.6` agreement embedded in its
  `warded/0.6` bundle → F1's subject with `agreement_id` vid(F1), the
  other with `agreement_id: null` (below the continuity set), `affected:
  null`, the conflict UNRESOLVED;
- a whole `warded/0.7` negotiation (genesis, events and bundle labelled
  `"warded/0.7"`, `bob` proposing F1 in its `warded/0.7` bundle) →
  INDETERMINATE `E_UNSUPPORTED_SPEC`, `negotiation_id` and everything
  else `null`;
- `bob` proposes `X`, a version 2 of F1 labelled `"warded/0.7"` (lineage
  `[F1]`) whose `depends_on` names its own `agreement_id`, vid(F1), in
  its `warded/0.7` bundle with both consents, and `alice` declares a
  conflict over vid(F1) and vid(X), F1 in its original bundle → outer
  VALID, UNDER_DISCUSSION; `X` PENDING with inner INDETERMINATE
  `E_UNSUPPORTED_SPEC`, `version: 2` and `agreement_id` vid(F1), since
  the self-dependency check of RFC-0004 A7.5 does not read the
  `depends_on` of an earlier-labelled agreement (RFC-0004 §4.1); the
  subjects F1 (`later_versions` [vid(X)]) and `X`, both with
  `agreement_id` vid(F1), the conflict UNRESOLVED; the same with a
  `depends_on` naming F4 pinned at vid(F1), an element of `X`'s lineage
  (two vectors; `negotiation/184-amendment-self-dependency` is the
  `warded/0.8` case, `agreement_id: null`).

Requests (`request/`; RFC-0007 §3, Q1, QB1, QA):

- the bound baseline for CF: the leaf adds `agreements: [vid(CF)]` and
  `counterparties: [bob]`, the request names vid(CF), and the bundle
  embeds CF's bundle, whose lineage element F1 is labelled `"warded/0.7"`
  → VALID, `agreement` {VALID, `null`, vid(CF), `WITHIN_VALIDITY`};
- the leaf and the request naming vid(F1), and the bundle embedding F1's
  original `warded/0.7` bundle → INDETERMINATE `E_AGREEMENT_UNCONFIRMED`,
  `agreement` {INDETERMINATE, `E_UNSUPPORTED_SPEC`, `null`, `null`} (a
  request binds to the carry-forward, never to the `warded/0.7` version);
- the leaf and the request naming vid(F1), and the bundle embedding CF's
  bundle → `E_AGREEMENT` (QA step 5: a request binds an exact version);
- the baseline request labelled `"warded/0.7"` (re-signed) inside a
  `warded/0.8` request bundle → `E_SCHEMA` (Q1: requests are re-issued);
- a whole `warded/0.7` request bundle (the request, resource delegation,
  status and bundle labelled `"warded/0.7"`, each re-signed) →
  INDETERMINATE `E_UNSUPPORTED_SPEC`, every field `null` except
  `key_revocation: "unsupported"` (QB1).

The generator's coverage test checks this list mechanically: one named
vector per item, both ways; the `fixture` members; and that in a VALID
`agreement/` vector the value `"warded/0.7"` appears only as the label of
a lineage element that is a frozen fixture, byte for byte.

Cross-checks: the Go and the clean-room TypeScript verifiers produce
identical parsed results on every continuity vector; every negotiation
candidate result, including those whose run halts at B1 while `Structure`
reads their agreement in continuity mode, equals the standalone RFC-0004
result of its bundle; every `agreement` summary of a request equals the
corresponding fields of the standalone result of its embedded bundle; and
the checks of "Continuity fixtures" pass with both command-line tools.

## Required coverage for M6 witnesses (normative)

M6 witnesses (ADR-0012) add one type of key event, the witnessed key event
`"warded.key-event.witnessed"` (RFC-0002 §5.10); one signed object, the
witness checkpoint (RFC-0002 §5.11), carried in the optional
`witness_checkpoints` member of an RFC-0004 bundle and of an RFC-0007
request bundle; one result key, `key_freshness`; the value `"fresh"` of
`key_revocation`; and three error codes, `E_KEY_STATE_STALE` and
`E_KEY_STATE_CONFLICT` (INDETERMINATE) and `E_DUPLICATE_CHECKPOINT`
(INVALID). They add no verifier input: the vectors below are run like
those above, and the freshness of a witnessed identity follows from the
bytes of the bundle and `verification_time` alone.

The vector set MUST contain at least the following. `alice-x` and `bob-x`
are `did:warded` identities whose inceptions are witnessed key events
("Test identities"): `alice-x` has the op key `alice-op-1` and commits to
`alice-rot-1` to `alice-rot-3` with threshold 2, `bob-x` has `bob-op-1`
and commits to `bob-rot-1` to `bob-rot-3` with threshold 2, and each has
`witnesses` `{"threshold": 2, "keys": [witness-1, witness-2, witness-3],
"max_age": 86400}`. Unless stated otherwise, a rotation of `alice-x` is
built as in "Required coverage for M2b" (rotation 1 names `alice-op-2`),
is a witnessed key event, and keeps those `witnesses`. The **fresh
checkpoints** of a key event are two checkpoints that name it (`head` its
`event_id`, `sequence` its own), one by `witness-1` issued at
`2026-12-08T11:00:00Z` and one by `witness-2` issued at
`2026-12-08T11:30:00Z`; at the verification time `2026-12-08T12:00:00Z`
they make the identity fresh, with `witnessed_at` `2026-12-08T11:00:00Z`.
An **unknown head** is a `head` that is the `event_id` of no key event of
the bundle, at `sequence` 1. Each item is one vector unless it lists
several.

Key event logs (`keys/`; RFC-0002 §5.10, K1, K2, K7, K9), 37 vectors:

- **fixed witnessed identity**: the inception of `alice-x` alone → VALID,
  one report with `sequence: 0`. The description quotes its payload, its
  `event_id` and the identifier, derived as for any inception (RFC-0002
  §2.2), so that any change to the hashing or the encoding breaks it;
- mixed chains: the plain inception of `alice-w`, then a witnessed soft
  rotation 1 (an identity adopts witnesses with any rotation) → VALID,
  `sequence: 1`; the inception of `alice-x`, then a plain rotation 1
  (which drops her witnesses: nothing is inherited) → VALID, `sequence: 1`
  (two vectors);
- a witnessed terminal rotation 1 → VALID, `terminal: true`; a witnessed
  hard rotation 1 that declares `alice-op-1` and lists one seal → VALID,
  `compromised: [alice-op-1]` (two vectors);
- `E_SCHEMA` (K1), one vector each: the witnessed type without
  `witnesses`; the plain type with `witnesses`; a `witnesses` object with
  a fourth member, and one without `max_age`; `witnesses.keys` empty, with
  9 entries, not ascending, with a duplicate, and with a `did:warded`
  entry; `witnesses.threshold` 0, and 4 with 3 keys; `witnesses.max_age`
  59 and 31536001 (13 vectors);
- accepted bounds: 8 witness keys; `max_age` 60 and 31536000 → VALID
  (three vectors);
- `E_KEY` (K2): a witness key in the RFC-0006 §6.5 list;
- `E_KEL` (K7): an inception whose op key is one of its witnesses, and one
  that commits to one of its witnesses as a rotation key (two vectors);
  the first of these also signed by `mallory-op` → `E_KEL_AUTHORITY` (K7
  checks the signers before the witnesses);
- `E_KEL` (K9 clause 4): a witnessed rotation one of whose witnesses is
  its own new op key, the op key of its parent, or a rotation key it
  commits to; a witnessed rotation 2 one of whose witnesses is the op key
  of the inception, an ancestor that is not its parent; a witnessed
  terminal rotation one of whose witnesses is the op key of its parent
  (five vectors); the first of these also signed by `mallory-op` →
  `E_KEL_AUTHORITY` (clause 2 before clause 4);
- the reach of clause 4 (RFC-0002 §5.10): a witnessed rotation 1 whose
  witnesses include a rotation key that it reveals and one that only its
  parent committed to → VALID;
- a former witness: a plain rotation 1 of `alice-x` whose op key is
  `witness-1`, a witness of the inception → VALID (clause 4 applies to
  witnessed rotations only); the same followed by a witnessed rotation 2
  that designates `witness-1` again → `E_KEL` (two vectors);
- a witnessed rotation 1 that reveals fewer rotation keys than its
  parent's threshold → `E_KEL_AUTHORITY` (the signer rules do not depend
  on witnesses);
- an element of the type `"warded.key-event.witness"`, still reserved,
  beside the inception of `alice-x` → INDETERMINATE
  `E_UNSUPPORTED_KEY_EVENT`, her report unaffected;
- two witnessed rotations of the inception of `alice-x` →
  `E_KEL_DUPLICITY`, `fork: 1`, `tip` the inception.

Agreements (`agreement/`; RFC-0004 B2, §8.4a and C9b, RFC-0003 C15,
RFC-0002 §7.5, §7.6 and §9.4), 91 vectors. Unless stated otherwise the
participants are `alice-x` and `bob` (a `did:key`), both consents are
self-signed, `alice-x`'s by `alice-op-1`, `key_events` holds her
inception, and `witness_checkpoints` holds the fresh checkpoints of that
inception. Where `bob-x` replaces `bob`, the bundle also holds his
inception and its fresh checkpoints, and his consent is self-signed by
`bob-op-1`. An identity that is not fresh has its consent not counted
(`state: "PROPOSED"`, listed in `missing_consents`).

- fresh, stale and conflict (KF1–KF4):
  - **fixed checkpoint**: participants `alice-x` and `bob-x` → VALID,
    `key_revocation: "fresh"`, two `key_freshness` entries, each
    `"fresh"`. The description quotes a checkpoint payload, its
    `checkpoint_id` and the tag it is signed under: any change to
    `warded/v1/witness-checkpoint-id`, to `warded/v1/witness-checkpoint`
    or to canonicalization breaks it;
  - the worked example of RFC-0002 §7.6 (several checkpoints by one
    witness, one checkpoint older than `max_age`) → VALID, `witnessed_at`
    the second greatest of the latest times of each witness;
  - equal times: a checkpoint by `witness-1` at `2026-12-08T11:00:00Z`,
    and one by each of `witness-2` and `witness-3` at
    `2026-12-08T11:30:00Z` → VALID, `witnessed_at` `2026-12-08T11:30:00Z`
    (equal values are counted separately);
  - one checkpoint; two checkpoints by the same witness; one by
    `witness-1` and one by `witness-4`, which `alice-x` does not
    designate, with an unknown head (ignored, so not a conflict) →
    INDETERMINATE `E_KEY_STATE_STALE`, the entry `"stale"` with
    `witnessed_at: null` (three vectors);
  - the window: a checkpoint exactly `max_age` seconds old → VALID, one
    second older → `E_KEY_STATE_STALE`; a checkpoint issued at the
    verification time → VALID, one second later → `E_KEY_STATE_STALE`
    (ignored); verified at `0001-01-01T00:01:00Z`, where `secs(at) −
    max_age` is negative → VALID, `window: "BEFORE_VALIDITY"` (five
    vectors);
  - the `witnesses` of the tip apply, not those of an ancestor: a rotation
    1 that lowers `max_age` to 3600, with checkpoints of it 3600 and 3601
    seconds old → `E_KEY_STATE_STALE`;
  - rotation 1 presented, with checkpoints of the inception only → VALID:
    every key event of `alice-x` in the bundle matches, not only the tip;
  - conflicts, each beside fresh checkpoints → INDETERMINATE
    `E_KEY_STATE_CONFLICT`, the entry `"conflict"` with `witnessed_at:
    null`: the `event_id` of the inception at `sequence` 1; an unknown
    head in a checkpoint far older than `max_age` (a conflict has no lower
    time bound); a checkpoint for `bob-x` that names the inception of
    `alice-x`, presented but not his (`bob-x` in conflict, `alice-x`
    fresh) (three vectors);
  - an unknown head in a checkpoint issued one second after the
    verification time → VALID (ignored);
- withheld key events (ADR-0009, scenario S4; RFC-0002 §9.3):
  - participants `alice-x` and `bob-x`, `alice-x`'s consent signed by
    `alice-op-1`, which her hard rotation 1 declares compromised. The
    rotation is withheld: with fresh checkpoints of the inception → VALID,
    `key_revocation: "fresh"` (witnesses bound the exposure to `max_age`,
    they do not close it); with checkpoints of the inception older than
    `max_age` → `E_KEY_STATE_STALE`; with a checkpoint of the rotation
    added to the fresh ones → `E_KEY_STATE_CONFLICT`. The rotation added
    to that last bundle → `E_KEY_COMPROMISED` (C9a before C9b), the entry
    `"fresh"` (four vectors);
  - hard rotation 1 presented, without checkpoints →
    `E_KEY_COMPROMISED` (C9a before C9b), the entry `"stale"`;
  - rotation 2 presented without rotation 1 (a gap), with fresh
    checkpoints of the inception → `E_KEL_MISSING` (C9a), the entry
    `"fresh"`; the same with a checkpoint of rotation 2 added →
    `E_KEL_MISSING`, the entry `"conflict"`: a dangling key event is not
    in `E(X)` and matches no checkpoint (two vectors);
  - fresh checkpoints and no key events → `E_KEL_MISSING`,
    `key_freshness: []`: without a resolved inception no witness is
    designated;
  - a withheld adoption, participants `alice-w` and `bob-w` with their
    plain inceptions, `alice-w`'s witnessed rotation 1 withheld, no
    checkpoints: her consent signed by `alice-op-1`, her key before the
    adoption → VALID, `key_revocation: "unchecked"`, `key_freshness: []`;
    the same with a checkpoint of the withheld rotation → the same result
    (KF1: an identity that no presented tip shows as witnessed has no
    relevant checkpoint); her consent signed by `alice-op-2`, which the
    withheld rotation introduces → `E_KEY_UNKNOWN` (three vectors);
  - the adoption presented, that bundle with her witnessed rotation 1 and
    still no checkpoints → `E_KEY_STATE_STALE`; the same and another
    rotation 1, signed by two of the rotation keys that her inception
    committed to → VALID, `fork: 1`, `key_revocation: "unchecked"`,
    `key_freshness: []`: the last key event before the fork designates no
    witnesses (RFC-0002 §9.3, ADR-0012 clarification 9) (two vectors);
- delegated consents and statuses (RFC-0003 C14, C15), with `alice-x`'s
  consent given by `agent-a` under a one-link chain (`check=status`) and a
  fresh status, the delegation and the status issued by `alice-x` and
  signed by `alice-op-1`:
  - the bundle → VALID, one `authority` entry; without checkpoints →
    `E_KEY_STATE_STALE`, `authority: []`; with an unknown head added →
    `E_KEY_STATE_CONFLICT`, `authority: []` (three vectors);
  - a chain whose only link has `check=none`, without checkpoints →
    `E_KEY_STATE_STALE`: C15.2 examines the root issuer whatever the
    `check` of the links;
  - order within C15: an expired root and no checkpoints →
    `E_AUTHORITY_EXPIRED` (C15.1); a status older than the link's
    `max_age` and no checkpoints → `E_KEY_STATE_STALE` (C15.2 before
    C15.3) (two vectors);
  - polarity (RFC-0002 §7.4): a status of `alice-x` that lists the link in
    `revoked` → INVALID `E_REVOKED` with fresh checkpoints, in the same
    bundle verified a day later, when she is stale, and with an unknown
    head added, when she is in conflict (three vectors); a status signed by
    `alice-op-2`, which her witnessed rotation 1 introduces, that lists the
    link signed by `alice-op-1` → INVALID `E_REVOKED` when she is stale and
    when she is in conflict: a status revokes what any key of its issuer
    signed, whether or not the issuer is fresh (two vectors);
  - identities on which no grant relies: an agreement between `alice` and
    `bob`, both `did:key`s, with a status of `alice-x`, her inception and
    no checkpoints → VALID, `key_freshness` with her entry `"stale"` (S8
    judges her key state, and nothing she granted is relied on); the same
    agreement with a checkpoint for `alice-x`, no status and no key events
    → VALID, `identities: []`, `key_freshness: []` (two vectors);
- `key_revocation` and the configuration of the tip (RFC-0002 §6.4, §9.4):
  - `alice-x` with `bob` → VALID, `key_revocation: "unsupported"`; with
    `bob-w`, not witnessed → VALID, `"unchecked"`; each with `alice-x`'s
    entry `"fresh"` (two vectors);
  - `alice-x` with `bob-w`, her plain rotation 1 presented, her consent
    signed by `alice-op-2`, no checkpoints → VALID, `"unchecked"`,
    `key_freshness: []` (she dropped her witnesses);
  - a fork at sequence 1 (two witnessed rotations of the inception), with
    fresh checkpoints of one branch: the consent signed by `alice-op-1` →
    VALID, basis `"superseded"`, the entry `"fresh"` under the witnesses
    of the inception, the last key event before the fork; signed by a key
    that only one branch introduces → `E_KEL_DUPLICITY`, the entry
    `"fresh"` (two vectors);
  - a fork whose branches do not keep the witnesses of the inception: one
    rotation 1 designates `witness-3` and `witness-4` with threshold 2,
    the other is a plain rotation; the consent signed by `alice-op-1`.
    With the fresh checkpoints of the inception → VALID, the entry
    `"fresh"`; with checkpoints of the first branch by `witness-3` and
    `witness-4` → `E_KEY_STATE_STALE`: the configuration of the last key
    event before the fork applies, not that of a branch (two vectors);
  - rotation 1 designates `witness-2` to `witness-4` with threshold 2: with
    checkpoints of it by `witness-1` and `witness-2` →
    `E_KEY_STATE_STALE` (`witness-1` is no longer designated); by
    `witness-2` and `witness-4` → VALID; the rotation withheld, the
    consent signed by `alice-op-1`, with `witness-1`'s checkpoint of it
    and checkpoints of the inception by `witness-2` and `witness-3` →
    `E_KEY_STATE_CONFLICT` (three vectors);
  - with `bob-x`, a witnessed terminal rotation 1 of `alice-x` and its
    fresh checkpoints, her consent signed by `alice-op-1` → VALID,
    `key_revocation: "fresh"`, basis `"superseded"`, her report
    `terminal: true`;
- checkpoints (CP1–CP7, RFC-0002 §6.5), each item adding elements after
  the two fresh checkpoints, by `witness-3` unless stated otherwise:
  - `E_SCHEMA` (CP1), one vector each: a seventh payload member; a `spec`
    member; a `witness` that is a `did:warded`; an `identity` that is a
    `did:key`; `sequence` 65536; a `head` that is the identifier of
    `alice-x`, not a hashref; another payload `type`; an `issued_at` with
    an offset; a `signature.key` that is a `did:warded`; `sequence` -1; a
    `signature.alg` with a space and a `signature.value` that ends in `=`,
    which the syntax of RFC-0004 §6.2 excludes (twelve vectors);
  - the greatest `sequence`, 65535, with an unknown head → INDETERMINATE
    `E_KEY_STATE_CONFLICT`: the element passes CP1, so its evidence counts;
  - `E_KEY` (CP2): a witness key in the RFC-0006 §6.5 list;
  - `E_DUPLICATE_CHECKPOINT` (CP3): the same checkpoint twice; a
    checkpoint, then the same payload with `alg: "X"`; a checkpoint with
    `alg: "X"`, then the same payload with its good signature (CP3
    compares the `checkpoint_id` of every earlier element, usable or not);
    a checkpoint, then the same payload signed by `witness-1` (CP3 before
    CP4) (four vectors);
  - `E_SIGNER_MISMATCH` (CP4): a payload naming `witness-3` signed by
    `witness-1`; the same with `alg: "X"` (CP4 before CP5) (two vectors);
  - `E_UNSUPPORTED_ALG` (CP5, INDETERMINATE): `alg: "X"` → `state:
    "ACCEPTED"`, `alice-x` still `"fresh"`;
  - `E_SIGNATURE_ENCODING` (CP6): a signature value that decodes to 63
    bytes; `E_SIGNATURE` (CP7): a signature of another message, and one
    made under the tag `warded/v1/revocation-status` (three vectors);
  - order of elements: a checkpoint that fails CP7, then one that fails
    CP1 → `E_SIGNATURE` (CP1 to CP7 run for one element before the next);
  - order of steps (RFC-0004 §8.1), with a checkpoint that fails CP7: a
    key event that fails K9 → `E_KEL_AUTHORITY`; a delegation that fails
    D1 → `E_SIGNATURE` (two vectors);
  - order of notes: a key event of a reserved type (K1), a checkpoint with
    `alg: "X"` (CP5) and a stale `alice-x` (C9b) →
    `E_UNSUPPORTED_KEY_EVENT`; the same without the key event of the
    reserved type → `E_UNSUPPORTED_ALG` (two vectors);
- the member (B1, B2): 256 checkpoints → VALID; 257, one checkpoint object
  instead of an array, and `null` → `E_SCHEMA` (four vectors); a bundle
  `spec` of `"warded/0.7"` and of `"warded/0.9"` → halt
  `E_UNSUPPORTED_SPEC`, no checkpoint read (two vectors);
- continuity with witnesses (RFC-0004 §4.1), two vectors named
  `NNN-cont-…` that carry the fixture F3 and name it in `fixture`: a
  `warded/0.8` version 2 over `[F3]`, whose participants `alice-w` and
  `bob-w` each adopt witnesses in a witnessed rotation 1 added to F3's key
  events, the consents signed by the new op keys → with fresh checkpoints
  of both rotations VALID, `agreement_id` vid(F3), `key_revocation:
  "fresh"`; without checkpoints INDETERMINATE `E_KEY_STATE_STALE`, still
  `agreement_id` vid(F3) ("Required coverage for M6 integration" adds a
  third, with these key events in supplied key snapshots).

Requests (`request/`; RFC-0007 QB2, §8.5, QA, QT), 17 vectors. Unless
stated otherwise the root is issued by `alice-x` to `agent-a` and signed
by `alice-op-1`, as is her status, `key_events` holds her inception, and
`witness_checkpoints` holds two checkpoints of it, by `witness-1` issued
at `2026-12-10T08:00:00Z` and by `witness-2` at `2026-12-10T08:30:00Z`:

- the bundle → VALID, `owner` `alice-x`, `key_revocation: "fresh"`, one
  entry `"fresh"`; without checkpoints → INDETERMINATE
  `E_KEY_STATE_STALE`, `owner` set, `authority: null`, `key_revocation:
  "unsupported"` (the chain is not counted); the latter verified at
  `expires_at` → `E_REQUEST_EXPIRED` (QT.1 before QT.2); with an unknown
  head in `witness-2`'s checkpoint → `E_KEY_STATE_CONFLICT` (four
  vectors);
- a checkpoint that fails CP7 → `E_SIGNATURE`; 257 checkpoints →
  `E_SCHEMA` (QB2); a third checkpoint, by `witness-3`, with `alg: "X"` →
  INDETERMINATE `E_UNSUPPORTED_ALG` (CP5), the chain still counted
  (`key_revocation: "fresh"`) (three vectors);
- an owner whose adoption is forked: the root issued by `alice-w` and
  signed, like her status, by `alice-op-1`, the op key of her plain
  inception; `key_events` with that inception, her witnessed rotation 1 and
  another rotation 1, signed by two of the rotation keys that the inception
  committed to; no checkpoints → VALID, `owner` `alice-w`, `fork: 1`,
  `key_revocation: "unchecked"`, `key_freshness: []` (RFC-0002 §9.3);
- the other codes that RFC-0007 §10 lists at a checkpoint step, each with a
  third checkpoint, by `witness-3` issued at `2026-12-10T08:45:00Z`: a
  seventh payload member → `E_SCHEMA` (CP1); a `witness` and
  `signature.key` in the RFC-0006 §6.5 list → `E_KEY` (CP2); signed by
  `witness-1` → `E_SIGNER_MISMATCH` (CP4); a signature value that decodes
  to 63 bytes → `E_SIGNATURE_ENCODING` (CP6) (four vectors; CP3 is in
  "Required coverage for M6 integration");
- order of steps (RFC-0007 §8.1), with a checkpoint that fails CP7: a
  disclosed arguments mismatch → `E_REQUEST_ARGS` (Q5 before CP1); a
  delegation that fails D1 → `E_SIGNATURE` (CP7 before D1) (two vectors);
- two runs, each with its own checkpoints (RFC-0007 §5.1): a request bound
  to a version between `alice-x` and `bob`, both consents self-signed,
  with her inception and its checkpoints in the request bundle and in the
  embedded bundle → VALID; without checkpoints in the embedded bundle →
  INDETERMINATE `E_AGREEMENT_UNCONFIRMED`, `agreement` `{"verdict":
  "INDETERMINATE", "error": "E_KEY_STATE_STALE", …}`, the chain still
  counted (`key_revocation: "fresh"`); without checkpoints in the request
  bundle → `E_KEY_STATE_STALE`, `agreement` VALID, the chain not counted
  (three vectors).

Negotiations (`negotiation/`; RFC-0005 §7.1, §9.8, §11.3), 4 vectors:
`alice-x` and `bob-x` found a negotiation and join it, and `bob-x`
proposes a version between them; the outer `key_events` hold both
inceptions, and so does the embedded bundle, with both self-signed
consents:

- fresh checkpoints of both inceptions in the embedded bundle → outer
  VALID, RESOLVED, `key_revocation: "unchecked"` (the outer record reads
  no verification time, so it is never `"fresh"`); the candidate ACCEPTED,
  its `result` VALID with `key_revocation: "fresh"`;
- the same without checkpoints → outer VALID, UNDER_DISCUSSION; the
  candidate PENDING, its `result` INDETERMINATE `E_KEY_STATE_STALE`;
- the same with a checkpoint that fails CP7 → outer VALID; the candidate
  PENDING, its `result` INVALID `E_SIGNATURE`;
- a `witness_checkpoints` member in the negotiation bundle itself → INVALID
  `E_SCHEMA` (B2: the outer record has no such member).

The vectors of "Required coverage for M2b" and "Required coverage for M5"
on reserved key event types keep their outcomes: `"warded.key-event."`
followed by any suffix other than `witnessed` is reserved as before.

The generator's coverage test checks this list mechanically: one named
vector per item, both ways, with its verdict and first code. The names
start with `witnessed-` in `keys/` and with `witness-` in `agreement/`,
`request/` and `negotiation/`.

Permutations: `error` is the only member of a result that can depend on
the order of `witness_checkpoints` (RFC-0002 §6.5, §7.6). Each
implementation's test suite MUST check this for every `agreement/` and
`request/` vector with two or more checkpoints, at least with the list
reversed and with its first element moved to the end.

Cross-checks: the Go and the clean-room TypeScript verifiers produce
identical parsed results on every vector, including `key_freshness` and its
order; every embedded candidate result equals its standalone RFC-0004
result, `key_freshness` included, and every `agreement` summary equals the
corresponding fields of the standalone result of its embedded bundle.
`interop/conformance.mjs` checks, on every result of both command-line
tools, that `key_freshness` is present where it is required, absent from
negotiation and key event log results, and `null` or an array of elements
with exactly its three keys. The commands and their arguments are those of
`warded/0.7`: `witness_checkpoints` is read from the bundle, and no option
is added.

One further check of `interop/conformance.mjs` uses the command `keys
merge`, assembler tooling of the Go command line only
(`protocol/README.md`): the checkpoints of the embedded bundle of
`negotiation/…-witness-negotiation-fresh`, given as `{"witness_checkpoints":
[…]}`, are merged into the negotiation bundle of
`…-witness-negotiation-stale`. They go into the embedded bundle that
judges `alice-x` and `bob-x`, never into the outer record (RFC-0002 §5.9).
Both command-line tools then verify the merged bundle and must give the
candidates of `…-witness-negotiation-fresh`.

## Supplied key history (M6)

The three entry points that verify a bundle take, beside the bundle and the
verification time, the key history that the relying party holds and
supplies: key event logs and key snapshots (RFC-0002 §6.6). An
`agreement/`, `negotiation/` or `request/` vector that supplies one says so
in its descriptor. All other vectors supply none, which is the same as an
empty history.

```json
{
  "id": "666-kel-history-snapshot-and-log",
  "description": "RFC-0002 §6, §6.2: three sources of one chain: …",
  "category": "valid",
  "invariants": [],
  "verification_time": "2026-12-08T12:00:00Z",
  "key_history": {
    "logs": ["log-1.json"],
    "snapshots": ["snapshot-1.json"]
  },
  "expected": { "verdict": "VALID", "error": null, "…": "…" }
}
```

```json
{
  "id": "710-history-usage-17-logs",
  "description": "RFC-0002 §6.6 H1: 17 supplied logs, …",
  "category": "usage",
  "invariants": [],
  "verification_time": "2026-12-08T12:00:00Z",
  "key_history": {
    "logs": ["log-1.json", "log-2.json", "…", "log-17.json"],
    "snapshots": []
  },
  "expected_usage_error": true
}
```

- `key_history`: an object with exactly the members `logs` and `snapshots`,
  each an array of file names; at most one of the two is empty. The files
  lie beside the bundle: `log-1.json`, `log-2.json`, … hold key event logs,
  `snapshot-1.json`, `snapshot-2.json`, … key snapshots. They are supplied
  in the order of the arrays, which is that of their numbers (so
  `log-2.json` before `log-10.json`). Each file is one input of its own,
  read as raw bytes like the bundle, and may be deliberately invalid. The
  member is absent, never `null` or empty, when nothing is supplied.
- `expected_usage_error`: `true`, or absent. When it is `true`, the history
  fails one of H1–H6 (RFC-0002 §6.6): the entry point reports a usage
  error, as it does for an invalid verification time, and produces no
  result, whatever the bundle. The descriptor then has `key_history`, the
  category `usage`, and no `expected`. Which check fails is for the reader
  of `description`: a usage error has no code, and a runner compares none.

A runner gives the entry point the bytes of these files and compares the
result as it does for a vector without a history. It MUST treat a
descriptor of another form, or one that names a missing file, as a
malformed vector.

**Command line.** Both command-line tools take the history as options, and
`interop/conformance.mjs` relies on the following rules on both:

- `--key-events <file>` supplies a key event log and `--key-snapshot
  <file>` a key snapshot, on `verify`, `verify-negotiation` and
  `verify-request` only: on any other command they are unknown options.
  They are two options because a log proves itself, while a snapshot is
  trusted (RFC-0002 §5.12).
- Each may be given any number of times. The order of the `--key-events`
  options is the order of the logs; how the two kinds are mixed has no
  meaning. (H1 limits the history, not the options: the 17th of either kind
  is a usage error like any other failure of H1–H6.)
- Otherwise they are written like the other options: `--name <file>` or
  `--name=<file>`, before or after the bundle and among the other options;
  in the first form, the next argument is the value whatever it looks like,
  and a missing value is a usage error.
- The file name `-` reads standard input, at most once over all the files
  that a command names, the bundle included: a second `-` is a usage error.
- A usage error, an unreadable file and a history that fails H1–H6 give
  exit status 64 and nothing on standard output, whatever the bundle. A
  line on standard error is informative.
- With a history that passes, the result is printed and the exit status
  follows from it as without one: 0 VALID, 1 INVALID, 2 INDETERMINATE, or 3
  for a VALID result of `verify-request` that names another owner or server
  than the ones expected.

## Key snapshot vector descriptor (M6)

A `snapshots/` vector exercises one of the two entry points on key
snapshots (RFC-0002 §8.1, §8.2), named by its member `entry`. For
`CheckKeySnapshot`, on `key-snapshot.json`:

```json
{
  "id": "038-binding-mismatch",
  "description": "RFC-0002 §8.1 S3: inception-only with bob-w's identifier: …",
  "category": "invalid",
  "invariants": [],
  "entry": "check-snapshot",
  "expected": {
    "verdict": "INVALID",
    "error": "E_KEY_SNAPSHOT",
    "snapshot_id": null
  }
}
```

For `SnapshotKeyEvents`, on `key-event-log.json`:

```json
{
  "id": "045-snapshot-rolling-overlap",
  "description": "RFC-0002 §8.2 (rolling): the base is the snapshot of …",
  "category": "valid",
  "invariants": [],
  "entry": "snapshot",
  "identity": "did:warded:…",
  "anchor": null,
  "base": "base-snapshot.json",
  "expected": {
    "error": null,
    "snapshot_id": "sha256:…",
    "sequence": 3
  },
  "expected_snapshot": "expected-snapshot.json"
}
```

- `category`, `invariants`: as for agreement vectors. The result of
  `SnapshotKeyEvents` has no verdict: `indeterminate` marks an error that
  says that something is missing, unsupported or forked, `adversarial` a
  forged base, and `invalid` any other error.
- Neither entry point takes a verification time or a supplied key history,
  and neither depends on a `spec` value: the descriptor has no such member.
- `identity`, `anchor` and `base` (`snapshot` only): the other inputs.
  `anchor` is an `event_id` or `null`; `base` is `"base-snapshot.json"`, a
  file read as raw bytes that may be deliberately invalid, or `null`.
- `expected`: the exact result object, without `detail`: exactly the keys
  `verdict`, `error` and `snapshot_id` for `check-snapshot`, and `error`,
  `snapshot_id` and `sequence` for `snapshot`.
- `expected_snapshot` (`snapshot` only): `"expected-snapshot.json"` when
  `error` is `null`, and `null` otherwise. The file holds the exact bytes
  that the entry point returns beside its result, the `warded-jcs-v1` form
  of the key snapshot, without a final newline. On an error, the entry
  point returns none.

A runner compares every field of `expected` exactly, and the bytes of the
key snapshot one by one.

**Command line.** Both command-line tools have the two following commands,
whose options are written as above, with the same rule for usage errors and
unreadable files (exit 64, nothing on standard output). Each option is
given at most once, and `-` at most once over all the files that a command
reads. A key event log in a file named `snapshot` or `check-snapshot` is
given to `keys` as `./snapshot`, and so on.

- `keys check-snapshot <key-snapshot-file>` takes one file and no option.
  It prints the result object as one line of JSON, and exits 0 (VALID) or 1
  (INVALID).
- `keys snapshot --identity <did:warded> [--anchor <event_id>] [--base
  <file>] [--out <file>] [--check <file>] <key-event-log-file>` prints the
  result object as one line of JSON, whatever the options, and exits 0 when
  `error` is `null` and 1 otherwise. A missing `--identity`, a value that
  is not a `did:warded` (W1), and an `--anchor` that is not a `hashref` are
  usage errors (exit 64), as RFC-0002 §8.2 says, and so is any number of
  logs but one.
  - `--out` names the file that receives the bytes of the key snapshot, and
    nothing else, when the command exits 0 and only then. The file is
    replaced as a whole or not at all, so that a relying party can extend
    its own key snapshot in place, with one file as `--base` and `--out`.
    A symbolic link is replaced, not followed. A temporary file that an
    interrupted run left behind never stops a later one. `--out -` is a
    usage error, and so is a file that cannot be written, but only when the
    command would write it: one that exits 1 does not try.
  - `--check` names a key snapshot to audit (RFC-0002 §8.2): when `error`
    is `null`, the command compares its `snapshot_id` with that of the key
    snapshot it made, and exits 1, with a line on standard error, if they
    differ or if `CheckKeySnapshot` rejects the file. The printed result
    does not change.

## Required coverage for M6 key snapshots (normative)

M6 key snapshots (ADR-0013) add one unsigned object, the key snapshot
(RFC-0002 §5.12); one optional input of the entry points that verify a
bundle, the supplied key history, with its checks H1–H6 (RFC-0002 §6.6);
two entry points, `CheckKeySnapshot` and `SnapshotKeyEvents` (RFC-0002
§8.1, §8.2); one result key, `key_snapshots`; and three error codes:
`E_KEY_SNAPSHOT` and `E_KEY_SNAPSHOT_LIMIT`, which only the two new entry
points report, and `E_KEY_SNAPSHOT_CONFLICT`, which `SnapshotKeyEvents`
reports and which makes the result of a bundle INDETERMINATE. The format of
bundles, key events and witness checkpoints does not change.

The vector set MUST contain at least the following. `alice-w` and `bob-w`,
their keys and their rotations are those of "Required coverage for M2b",
`alice-x`, `bob-x`, their `witnesses` and the fresh checkpoints those of
"Required coverage for M6 witnesses". A name such as `kel-baseline` is that
of the vector which an item changes. The **snapshot of** key events is the
key snapshot that `SnapshotKeyEvents` makes from them; the generator builds
it from the events that it minted, not with the implementation under test.
A log or a snapshot is **supplied** when it is in `key_history`. The
**takeover rotation** of an identity is a rotation 1, chained to its
inception, that names `mallory-op` and is signed by `mallory-op` and
`mallory-rot-1`, keys that the inception never committed to: K9 clause 2
rejects it. An identity report in the **null form** has `tip`, `sequence`,
`terminal` and `fork` `null` and `compromised` `[]`. Each item is one
vector unless it lists several.

`CheckKeySnapshot` (`snapshots/`; RFC-0002 §5.12, §8.1), 41 vectors. The
**life-cycle snapshot** is that of the log of `keys/005-life-cycle`: the
inception of `alice-w`, soft rotation 1, hard rotation 2, which declares
`alice-op-1`, and terminal rotation 3.

- **fixed key snapshot**: the snapshot of the inception of `alice-w` →
  VALID. The description quotes its `warded-jcs-v1` form and its
  `snapshot_id`, so that any change to the hashing or the encoding breaks
  it;
- VALID: the life-cycle snapshot, whose last record has only `event` and
  `nonce`; the same with its members in another order, an escaped character
  and more whitespace → the same `snapshot_id`; the snapshot of a mixed
  chain of `alice-x` (witnessed inception and rotation 1, plain rotation 2,
  witnessed terminal rotation 3); a snapshot with 1024 records, all but the
  first made up: a key snapshot is a claim, and no step compares it with an
  event (four vectors);
- two `identity` members → `E_DUPLICATE_KEY` (P1);
- `E_SCHEMA` (S1), one vector each: the `type`
  `"warded.key-event.snapshot"` (the reserved family of RFC-0002 §5.8 has
  no rule here); a `did:key` as `identity`; a `spec` member; `records`
  empty, and with 1025 records; a record with `seals`, one with `sequence`
  and one without `nonce`; a record 0 without `key` and `next`, and one
  with `compromised`; a record that is not the last without `key` and
  `next`, one with `key` only and one with `next` only; an `event` with an
  uppercase digit; a `nonce` decoding to 15 and to 65 bytes; `next` with
  unsorted `digests`, and with a `threshold` greater than their number;
  `compromised` empty, unsorted and with 17 keys; `witnesses` `null`, with
  `threshold` 0, with a `threshold` greater than the number of keys, with
  unsorted `keys`, with 9 keys, and with `max_age` 59 and 31536001 (28
  vectors);
- `E_KEY` (S2): a `key`, a `compromised` entry and a witness key in the
  RFC-0006 §6.5 list (three vectors);
- `E_KEY_SNAPSHOT`: the identifier of `bob-w` over the record of
  `alice-w`'s inception (S3); two records with the same `event` (S4) (two
  vectors);
- order of the steps: a key that fails S2 in one record and a `seals`
  member in a later one → `E_SCHEMA` (S1 reads every record first); a key
  that fails S2 and the identifier of `bob-w` → `E_KEY` (S2 before S3) (two
  vectors).

`SnapshotKeyEvents` (`snapshots/`; RFC-0002 §8.2), 39 vectors. `identity`
is `alice-w`, `anchor` and `base` are `null`, and a success gives the exact
bytes, unless an item says otherwise.

- the log of `keys/005-life-cycle` → the life-cycle snapshot, `sequence:
  3`; its events in reverse order with the inception of `bob-w` between
  them → the same bytes; rotation 1 as `anchor` → two records, `sequence:
  1` (three vectors);
- rolling: the snapshot of the inception and rotation 1 as `base`, with a
  log of rotations 1 to 3, and with a log of rotations 2 and 3 → the bytes
  of the life-cycle snapshot (two vectors);
- never shorter: a `base` up to rotation 2 and a log of the inception and
  rotation 1 → the base again; a `base` up to rotation 1 and an empty log →
  the base again; a `base` up to rotation 2, an empty log and the inception
  as `anchor` → one record (three vectors);
- the inception and rotation 1 of `alice-w`, and rotation 2 of `bob-w`
  without its parent, or the inception and two rotations 1 of `bob-w` → two
  records: a gap or a fork of another identity does not matter (two
  vectors);
- the log of `alice-x`'s witnessed inception, witnessed rotation 1 and
  plain rotation 2 → `witnesses` in records 0 and 1, none in record 2; the
  snapshot of her inception as `base` and the same log → the same bytes
  (two vectors);
- N5: a `base` of 1023 records and the next rotation → 1024 records,
  `sequence: 1023`; a `base` of 1024 records and the next rotation →
  `E_KEY_SNAPSHOT_LIMIT`; a `base` of 445 large records and a terminal
  rotation → a key snapshot of exactly 1 048 576 bytes; one byte more →
  `E_KEY_SNAPSHOT_LIMIT`; that `base` of 1024 records and the next rotation,
  with rotation 1 as `anchor` → two records: the limit counts the events up
  to the anchor, not up to the tip (five vectors);
- `E_KEY_SNAPSHOT` (N0): a key snapshot of `bob-w` as `base`; a `base` with
  a `spec` member and a log that is not JSON (N0 has one code, and runs
  before the log is read) (two vectors);
- N1: a log that is not JSON → `E_JSON`; a key snapshot in place of the log
  → `E_SCHEMA`; the inception and the takeover rotation →
  `E_KEL_AUTHORITY`; the inception of `alice-w`, and that of `bob-w` with
  his takeover rotation → `E_KEL_AUTHORITY`; the inception twice →
  `E_DUPLICATE_KEY_EVENT`; the inception and an element of the type
  `"warded.key-event.witness"` → `E_UNSUPPORTED_KEY_EVENT`; the inception
  and rotation 1 with `alg: "X"` → `E_UNSUPPORTED_ALG`; the last log
  followed by that reserved element → `E_UNSUPPORTED_KEY_EVENT` (a mark of
  K1 before one of K4); rotation 1 without the inception, and the reserved
  element → `E_UNSUPPORTED_KEY_EVENT` (N1 before N2) (nine vectors);
- `E_KEL_MISSING`: rotation 1 without the inception (N2); the inception and
  rotation 2, with the inception as `anchor` (N3, a gap); an `anchor` that
  neither the log nor a base has, and one that is the inception of `bob-w`,
  which the log holds (N4); an `identity` made of the digits of rotation
  1's `event_id`, a `base` whose only record is that rotation, and a log of
  the inception and rotation 1 (N2 is reported before the conflict that KC
  marks); the inception, two rotations 1 and a rotation 3 whose parent is
  missing (N3, a gap before a fork); a `base` of 1024 records and the next
  rotation, with an `anchor` that neither has (N4 before N5) (seven
  vectors);
- `E_KEL_DUPLICITY` (N3, a fork): the inception and two rotations 1, with
  the inception as `anchor`; a `base` up to one rotation 1 and a log of the
  other (two vectors);
- `E_KEY_SNAPSHOT_CONFLICT` (N3): a forged `base`, whose record of rotation
  1 commits to other rotation keys, and a log of rotation 2 (K9 against the
  record); the same `base`, and a log of rotation 1 (KC), of the other
  rotation 1 and of a rotation 3 whose parent is missing (a conflict is
  reported before a gap and a fork) (two vectors).

Agreements with supplied logs (`agreement/`; RFC-0002 §6, §6.6, §7.1), 18
vectors. Unless stated otherwise, here, in the next list and in that of the
usage errors, the bundle is that of `kel-baseline`: the participants are
`alice-w` and `bob` (a `did:key`), both consents are self-signed,
`alice-w`'s by `alice-op-1`, and `key_events` holds her inception.

- a log equals inlining (E1): the bundle of `kel-soft-rotation` without its
  `key_events`, with the same two key events in one supplied log, and in
  two, rotation 1 first → the result of `kel-soft-rotation` (two vectors);
- merging (K3): the inception in the bundle and in a log, and rotation 1 in
  two logs → VALID; the inception twice in `key_events`, and supplied →
  INVALID `E_DUPLICATE_KEY_EVENT`; an inception with `alg: "X"` in the
  bundle and the usable copy in a log → INDETERMINATE `E_UNSUPPORTED_ALG`,
  `alice-w` missing (the bundle's copy wins); the reverse → VALID, without
  a note; rotation 1 in two logs, its members in another order in one →
  VALID (H4 compares `warded-jcs-v1` bytes); a copy of rotation 1 that
  lacks the signature of one of its two rotation keys in the bundle, and
  the genuine copy in a log → INVALID `E_KEL_AUTHORITY` (K9 checks the
  bundle's copy) (six vectors);
- a floor: a supplied hard rotation 1 declares `alice-op-1`, and the bundle
  withholds it → INDETERMINATE `E_KEY_COMPROMISED`;
- joint verification: a log that holds only the takeover rotation → INVALID
  `E_KEL_AUTHORITY`, and the same at a verification time in 2031 (two
  vectors);
- supplied elements that K1 or K4 marks: rotation 1 with `alg: "X"` →
  `E_UNSUPPORTED_ALG`; an element of the type `"warded.key-event.witness"`
  → `E_UNSUPPORTED_KEY_EVENT`; the consents are counted in both (two
  vectors);
- gaps: the inception and rotation 2 in the bundle, rotation 1 supplied →
  VALID; rotation 2 alone supplied → INDETERMINATE `E_KEL_MISSING` (two
  vectors);
- forks: the inception and rotation 1 in the bundle, a consent signed by
  `alice-op-2`, and another rotation 1 supplied → INDETERMINATE
  `E_KEL_DUPLICITY`; no key event in the bundle, the inception and two
  rotations 1 supplied → VALID, `fork: 1`, `alice-op-1` superseded: a fork
  in the history is no usage error (two vectors);
- H5: four logs of 256, 256, 256 and 1 elements, which are 768 after
  merging, 767 of them of the type `"warded.key-event.witness"` → accepted:
  INDETERMINATE `E_UNSUPPORTED_KEY_EVENT`, the consents counted.

Agreements with supplied key snapshots (`agreement/`; RFC-0002 §5.12,
§6.2–§6.4, §7), 49 vectors:

- **fixed key snapshot in a result**: no `key_events`, and the snapshot of
  the inception → VALID, `key_snapshots` with its `snapshot_id`; the
  description quotes both;
- records as parents and as sources of keys (K8a, KS6): rotation 1 in
  `key_events`, the snapshot of the inception and a consent signed by
  `alice-op-2` → VALID, `sequence: 1`; no `key_events` and the snapshot of
  the inception and rotation 1 → VALID, `alice-op-1` superseded; the
  snapshot of the inception, rotation 1 in a supplied log and rotation 2 in
  `key_events` → VALID, `sequence: 2` (three vectors);
- covered records: the snapshot of an inception that the bundle holds →
  VALID, listed in `key_snapshots`; the bundle's copy with `alg: "X"` →
  `E_UNSUPPORTED_ALG`, the consent counted: an unusable element covers no
  record (two vectors);
- a floor: a record of a hard rotation 1 that the bundle withholds and that
  declares `alice-op-1` → INDETERMINATE `E_KEY_COMPROMISED`;
- below the anchor: a rotation 2 in `key_events` that declares the op key
  of record 0 → `E_KEY_COMPROMISED`; another rotation 1 in `key_events`
  against a snapshot up to rotation 2 → `E_KEL_DUPLICITY` for a consent
  signed by the op key of record 1, and VALID for one signed by that of
  record 0 (three vectors);
- a rotation that fails K9: the takeover rotation in `key_events`, with the
  inception known only from the snapshot → INDETERMINATE
  `E_KEY_SNAPSHOT_CONFLICT`, `alice-w` missing, her report in the null form,
  the snapshot listed; with the inception in `key_events` in place of the
  snapshot, and beside it → INVALID `E_KEL_AUTHORITY`; the key events of
  `kel-promotion` with all but the last known only from the snapshot →
  `E_KEY_SNAPSHOT_CONFLICT` (clause 3: no promotion of a key that a record
  committed to); the first of these vectors with `bob-w`'s inception and a
  rotation 1 of `bob-w` that declares `mallory-op` → INVALID `E_KEL` (K9 goes
  on after a conflict); the inception in `key_events`, the takeover rotation
  in a supplied log, and a snapshot whose record of the inception commits to
  `mallory-rot-1` → INVALID `E_KEL_AUTHORITY` (the history passes H6, and K9
  runs again in a run where KC marks a conflict) (six vectors);
- the other clauses of K9 read every record as they read a key event. The
  last rotation, which breaks one clause, is alone in `key_events`, and its
  ancestors are known only from the snapshot → `E_KEY_SNAPSHOT_CONFLICT`,
  with the result of the first vector of the item above: a rotation 1 that
  reveals one rotation key where the inception requires two (clause 2, signer
  rule 1); a rotation 2 that reveals the op key of record 0, to which record
  1 committed as a rotation key (signer rule 4); a rotation 2 that names the
  op key which record 1 declares (clause 3); a witnessed rotation 2 one of
  whose witnesses is the op key of record 1 (clause 4) (four vectors);
- a record that differs from the event that covers it (KC) →
  `E_KEY_SNAPSHOT_CONFLICT`: another `key`; another `next.threshold`, with
  the same `digests`; no `compromised` where the event declares a key;
  records 1 and 2 in the wrong order, so that the parents of rotation 2 form
  a loop, on which a verifier must still end; another `nonce`; a snapshot up
  to rotation 2 whose record 1 names a made-up event, so that only the `prev`
  of rotation 2 differs, with rotations 1 and 2 in `key_events`, and with
  rotation 2 alone (a dangling element covers its record, and KS0 comes
  before the gap of KS2); a second record that is `bob-w`'s rotation 1, which
  `key_events` holds with his inception → `alice-w` missing, `bob-w`'s
  consent counted (KC marks one identity) (eight vectors);
- a snapshot is trusted: one that summarizes the takeover rotation after
  the inception, and a consent signed by `mallory-op` → VALID; only making
  the snapshot again exposes it;
- seals on demand (RFC-0002 §5.12): a snapshot up to hard rotation 1, which
  declares `alice-op-1` and seals the consent, with that rotation in
  `key_events` → VALID, `"sealed"`; without it → `E_KEY_COMPROMISED` (two
  vectors);
- statuses (RFC-0002 §7.4, RFC-0004 §9.1): `kel-delegation` plus a status
  signed by `alice-op-2` that revokes the link, with the snapshot of the
  inception and rotation 1 → INVALID `E_REVOKED`, the same at a
  verification time in 2031, and without the snapshot → INDETERMINATE
  `E_KEY_UNKNOWN`; the statements of `kel-added-rotation-revokes`, with its
  key events known only from a snapshot, which has no seals → VALID, and
  with the sealing rotation in `key_events` → INVALID `E_REVOKED` (five
  vectors);
- the op keys of records count for C14a: `kel-delegation` with a snapshot
  whose rotation 1 names the delegate `agent-a` → INDETERMINATE
  `E_PARTY_KEY`;
- `key_snapshots`: a snapshot of `bob-w`, whom the run does not judge →
  VALID, `[]`; the snapshots of `alice-w` and `bob-w`, both participants,
  supplied in the order opposite to that of the result → VALID, both listed
  in byte order (two vectors);
- the reach of a conflict: `alice-w` and `bob-w` participate, and
  `key_events` holds `bob-w`'s inception and a rotation of `bob-w` whose
  `prev` is `alice-w`'s inception, known only from her snapshot → both
  consents missing, both reports in the null form; `kel-delegation` with
  the takeover rotation as its only key event and the snapshot of the
  inception → `E_KEY_SNAPSHOT_CONFLICT` (D9, C10); `kel-delegation` plus a
  status of `bob-w`, who is no participant and whose takeover rotation
  conflicts with his snapshot, signed by `mallory` →
  `E_KEY_SNAPSHOT_CONFLICT` (S8), and signed by `mallory-op` → VALID (the
  key is in the chain, so S8 adds no note); a participant whose identifier
  is made of the digits of the `event_id` of `alice-w`'s rotation 1, with a
  snapshot whose only record is that rotation, and `alice-w`'s events in
  `key_events` → `E_KEY_SNAPSHOT_CONFLICT` (KS0 before KS1); `alice-w`
  consenting through `agent-a`, and a snapshot of `bob-w` whose rotation 1
  names `agent-a` and conflicts with his takeover rotation → `E_PARTY_KEY`,
  both missing (C14a reads the op keys of an identity in conflict) (six
  vectors);
- H1: 16 logs and 16 key snapshots → VALID;
- a B1 halt with a supplied key snapshot → `E_UNSUPPORTED_SPEC`,
  `key_snapshots: null`;
- never in a bundle: an element of `key_events` whose payload is a key
  snapshot → INVALID `E_SCHEMA` (K1: its `type` is not reserved); a bundle
  with a `key_snapshots` member → INVALID `E_SCHEMA` (B2) (two vectors).

Agreements of witnessed identities with a supplied history (`agreement/`;
RFC-0002 §5.10, §6.4, §7.6), 17 vectors. Unless stated otherwise, the
participants are `alice-x` and `bob-x`, both consents are self-signed by
the op keys of their inceptions, `key_events` holds `bob-x`'s inception,
and `witness_checkpoints` holds its fresh checkpoints and those of
`alice-x`'s inception:

- the snapshot of `alice-x`'s inception → VALID, `key_revocation: "fresh"`,
  both identities fresh; the same without her checkpoints →
  `E_KEY_STATE_STALE`; a snapshot up to a witnessed rotation 1, one
  checkpoint that names record 0 and two that name record 1 → VALID, fresh
  (three vectors);
- KC reads `witnesses`: her inception in `key_events` too, and a record
  with another `threshold`, with another `max_age`, with one witness key
  fewer, or without `witnesses` → `E_KEY_SNAPSHOT_CONFLICT`, and no entry
  for `alice-x` in `key_freshness`; the bundle of `kel-baseline`, and a
  record of `alice-w`'s plain inception with `witnesses` → the same code
  (absent equals only absent) (five vectors);
- her inception in `key_events`, and checkpoints that name her rotation 1:
  with rotation 1 in a supplied log → VALID, fresh; without →
  `E_KEY_STATE_CONFLICT` (two vectors);
- her inception and its fresh checkpoints, and a supplied rotation 1: with
  the same witnesses → VALID, still fresh; with other witnesses →
  `E_KEY_STATE_STALE`; a plain key event → VALID, `key_revocation:
  "unchecked"`, no entry for her (three vectors);
- the bundle of `kel-baseline` and a supplied witnessed rotation 1 of
  `alice-w` → `E_KEY_STATE_STALE`;
- a supplied adoption and a fork (RFC-0002 §9.3): the participants are
  `alice-w` and `bob-w`, who consent with the op keys of their inceptions;
  `key_events` holds these inceptions and another rotation 1 of `alice-w`,
  signed by two of the rotation keys that hers committed to; no
  checkpoints. Her witnessed rotation 1 supplied in a log, or in the
  snapshot of it and the inception → VALID, `fork: 1`, `key_revocation:
  "unchecked"`, `key_freshness: []`; supplied in a log with a rotation 2
  after it that declares `alice-op-1` → `E_KEY_COMPROMISED`, still `fork:
  1`: a declaration counts on every branch (three vectors).

Usage errors (`agreement/`; RFC-0002 §6.6), 19 vectors:

- H1: 17 logs; 17 key snapshots (two vectors);
- H2: an array of key events; a key snapshot; a log with two `type`
  members; a log of 257 elements (four vectors);
- H3: a key snapshot with an unknown member; two key snapshots of
  `alice-w`, one of which extends the other; key snapshots of `alice-w` and
  `bob-w` with a record of the same event (three vectors);
- H4: an inception with an unknown payload member (K1); a rotation, without
  its parent, that declares a key in the RFC-0006 §6.5 list (K2); one with
  a forged signature (K6), also without its parent; two authentic copies of
  rotation 1 with different signatures (four vectors);
- H5: 769 elements after merging;
- H6: the inception and the takeover rotation in one log, in two logs, and
  in a key snapshot and a log; a log with rotation 1 and a key snapshot
  whose record of it names another key (KC) (four vectors);
- a bundle that is INVALID `E_SCHEMA` on its own and a history that fails
  H6 → a usage error: H1–H6 run before P1.

Negotiations (`negotiation/`; RFC-0005 §3, §9.5, §9.8, §11.3), 9 vectors.
The scenario is the MVP with `alice-w` in place of `alice`; her events and
her consent on `V2` are signed by `alice-op-1`, and there are no
`key_events` unless an item says so:

- the history reaches the outer record and every embedded run: her
  inception in a supplied log, and in a supplied key snapshot → VALID,
  RESOLVED, `V2` ACCEPTED; the snapshot is listed in the outer result and
  in the candidate's (two vectors);
- the key events of the outer record still do not reach an embedded bundle
  (ADR-0009, confirmation 9): her inception in the outer `key_events` only
  → outer VALID, inner INDETERMINATE `E_KEL_MISSING`, `V2` PENDING; the
  same with a supplied key snapshot of `bob-w` → the same, `key_snapshots:
  []` in both results (two vectors);
- a supplied declaration reaches a candidate: her inception in both
  `key_events`, her events signed by `alice-op-2`, and a supplied hard
  rotation 1 that names that key and declares `alice-op-1` → outer VALID,
  inner INDETERMINATE `E_KEY_COMPROMISED`, `V2` PENDING;
- V9: the takeover rotation in both `key_events`, and the snapshot of the
  inception → INDETERMINATE `E_KEY_SNAPSHOT_CONFLICT`: her events are not
  established, so she is no member and `charlie`'s join is inert; `V2`
  PENDING with the same code; every report of her in the null form;
- joint verification: her inception in the outer `key_events` and the
  takeover rotation in a supplied log → INVALID `E_KEL_AUTHORITY`;
- each run reads its own key events and the same history: her inception in
  `V2`'s bundle only, and rotation 1 alone in a supplied log → outer
  INDETERMINATE `E_KEL_MISSING` (V9), inner VALID with `alice-op-1`
  superseded;
- a usage error: a history that fails H6 beside a VALID negotiation bundle.

Requests (`request/`; RFC-0007 §5.1, §8.1, §8.7, §9.2), 17 vectors. Unless
stated otherwise, the request is that of `warded-owner`, whose root
delegation `alice-w` issues to `agent-a` and signs, like her status, with
`alice-op-1`; there are no `key_events`:

- her inception in a supplied log → VALID, the result of `warded-owner`;
  without the log → `E_KEL_MISSING`, `owner: null` (two vectors);
- rotation 1 in `key_events`, the snapshot of the inception, and a status
  signed by `alice-op-2` → VALID, `alice-op-1` superseded;
- conflicts: the takeover rotation in `key_events` and the snapshot of the
  inception → `E_KEY_SNAPSHOT_CONFLICT`, `owner: null`; the M5 baseline
  plus a status of `bob-w`, whose takeover rotation conflicts with his
  snapshot, signed by `mallory` → `E_KEY_SNAPSHOT_CONFLICT` (S8), the chain
  counted (two vectors);
- a floor: the inception in `key_events`, and a snapshot whose record of
  rotation 1 declares the key that signed the root → `E_KEY_COMPROMISED`,
  `owner: null`;
- a request bound to a version between `alice-w` and `bob`: the snapshot of
  her inception, supplied once, serves the request bundle and the embedded
  one → VALID; her inception in the `key_events` of the request bundle only
  → `E_AGREEMENT_UNCONFIRMED` (two vectors);
- a request bound to a version between `alice-w` and `bob-w`, whose
  inception only the embedded bundle holds, and his takeover rotation in a
  supplied log → INVALID `E_AGREEMENT`: the history passes H6 and the
  request bundle's own run, and the embedded run is INVALID;
- the history is shared by the two runs, checkpoints are not: a request of
  `alice-x` bound to a version between her and `bob`, with the snapshot of
  her inception and its checkpoints in both bundles → VALID, fresh; without
  those of the embedded bundle → `E_AGREEMENT_UNCONFIRMED`, its summary
  `E_KEY_STATE_STALE` (two vectors);
- the two `key_snapshots` lists of a bound request, that of the result and
  that of its `agreement` summary, each request VALID. The version is
  between `alice` (a `did:key`), who owns the resource, and `bob-w` or
  `bob`; where the run of the request is to judge `alice-w`, the request
  bundle also holds a status by `alice-w` that lists no delegation; no
  bundle has `key_events`, and the inceptions are known only from the
  supplied snapshots (five vectors):
  - only the embedded run uses one (`bob-w`) → `key_snapshots: []`,
    `agreement.key_snapshots` with his;
  - only the run of the request uses one (the version is between `alice` and
    `bob`, and `alice-w` issues the status) → `key_snapshots` with hers,
    `agreement.key_snapshots: []`;
  - both, each its own (`bob-w`, and the status by `alice-w`; both snapshots
    supplied) → hers in the first list, his in the second;
  - both, one in common: the owner is `alice-w`, the counterparty `bob-w`,
    and both snapshots are supplied, the greater `snapshot_id` first → hers
    in the first list, both in the second, in byte order;
  - neither: between `alice` and `bob`, with a supplied snapshot of `bob-w`,
    whom no run judges → `[]` in both, never `null`;
- a usage error: a history that fails H6.

The generator's coverage test checks this list mechanically: one named
vector per item, both ways, with its outcome (the verdict and first code,
the usage error, or the result of the `snapshots/` entry point). Beside the
`snapshots/` vectors, the names start with `kel-history-`, `history-usage-`
or `kel-key-snapshot`; the only other vectors with a `key_history` are those
of "Required coverage for M6 integration".

**Properties.** The following hold for every input (RFC-0002 §5.12, §6.6,
§8.2). An implementation MUST satisfy them on the inputs described here,
which are built from the vectors, and `interop/conformance.mjs` checks that
both command-line tools do. The **bundles** of an input are the bundle
itself and the bundles embedded in it: the elements of `agreements` in a
negotiation bundle, the `agreement` of a request bundle.

- **A log equals inlining (E1).** Take each `agreement/`, `negotiation/`
  and `request/` vector without `key_history` whose input is a well-formed
  JSON object (RFC-0006 §2.1), in whose bundles every `key_events` member
  is an array, and in which two elements of these arrays with equal
  `payload` members are equal. Let `U` be the list of the distinct
  elements, in order of appearance, where it has 1 to 256 elements. The
  input without any `key_events`, with `U` supplied as two logs, its second
  half first, gives the result that the input gives without a history when
  `U` is the `key_events` of each of its bundles (where this input is at
  most 1 MiB, as it is for every vector today). For an `agreement/`
  vector whose `key_events` has no two equal elements, that result is its
  `expected`. If `VerifyKeyEvents` finds the log of `U` INVALID, supplying
  `U` is a usage error instead.
- **A key snapshot equals the history it summarizes (E2).** Take the same
  vectors, where the log of `U` is VALID and has at most 32 elements. For
  each identity that `VerifyKeyEvents` reports and each key event of its
  chain, supply the key snapshot with that event as `anchor`, and one log
  of the elements of `U` that it does not summarize and of those that have
  `seals`, to the input without any `key_events`. The result is that of E1,
  except for the `key_snapshots` lists: that of each result object, and that
  of the `agreement` summary of a request result. The summary does not say
  which identities its run judged: verifying the embedded agreement bundle
  alone, with `U` as its `key_events`, does.
- **Rolling.** For each `keys/` vector whose log is VALID, each identity
  that it reports and each key event of its chain: the snapshot up to that
  event, given as `base` with a log of the later key events of the identity
  only, gives the bytes of the snapshot of the whole log.
- **Order.** For each vector with two or more supplied logs, the logs in
  reverse order give the same verdict and, unless it is INVALID, the same
  result; a usage error stays one. The key snapshots in reverse order
  change nothing.

Cross-checks: the Go and the clean-room TypeScript verifiers produce
identical parsed results on every vector, `key_snapshots` and its order
included, the same usage errors, and the same bytes for every key snapshot
that they make; every embedded candidate result equals the standalone
RFC-0004 result with the same supplied key history, and every `agreement`
summary the corresponding fields of the standalone result of its embedded
bundle. `interop/conformance.mjs` checks, on every result of both
command-line tools, that `key_snapshots` is present where it is required
and absent from key event log results, that it is `null` exactly when
`identities` is, and that it otherwise holds distinct `hashref`s in byte
order, at most one for each identity report, and that
`agreement.key_snapshots` is `null` exactly when the embedded run is absent
or halted. The `keys/` vectors of the earlier milestones and the command
that runs them do not change.

## Required coverage for M6 integration (normative)

A run can meet the three parts of M6 at once: the participants of a
carry-forward may be witnessed, their key events may come from a supplied
key history, and a conflict with a key snapshot may stand beside a conflict
with a witness checkpoint. The integration adds no rule, no result key and
no error code: each vector below follows from the steps that ADR-0011,
ADR-0012 and ADR-0013 added, in the order of RFC-0004 §8.1, RFC-0005 §9.1
and RFC-0007 §8.1.

The vector set MUST contain at least the following, beside the vectors on
two parts at once that the lists above already have ("Agreements of
witnessed identities with a supplied history", "continuity with
witnesses"). The identities, the **fresh checkpoints** and an **unknown
head** are those of "Required coverage for M6 witnesses"; the **takeover
rotation**, the **snapshot of** key events, what is **supplied** and the
**null form** of a report those of "Required coverage for M6 key
snapshots". Both consents of every agreement are self-signed. Each item is
one vector unless it lists several.

Two kinds of conflict (`agreement/`; RFC-0004 §8.1, RFC-0002 §7.1, §7.6), 7
vectors:

- none: the participants are `alice-w`, whose inception is known only from
  the supplied snapshot of it, and `bob-x`, whose inception is in
  `key_events` with its fresh checkpoints → VALID, `key_revocation:
  "unchecked"` (`alice-w` is not witnessed), one `key_freshness` entry, that
  of `bob-x`, `"fresh"`, and `key_snapshots` with the snapshot;
- one of each, on two identities: that bundle with the takeover rotation of
  `alice-w` in `key_events` (K9 fails against the record) and a checkpoint
  of `bob-x` by `witness-3` with an unknown head. Neither consent counts,
  and both conflicts are reported: `state: "PROPOSED"`, both participants in
  `missing_consents`, `alice-w`'s report in the null form, `bob-x`'s entry
  `"conflict"`, the snapshot listed, `key_revocation: "unsupported"`. The
  five vectors have this result and differ only in `error`, the first noted
  reason:
  - `alice-w`'s consent first in `consents` → `E_KEY_SNAPSHOT_CONFLICT`
    (C9a of the first consent);
  - `bob-x`'s consent first → `E_KEY_STATE_CONFLICT` (C9b of the first
    consent runs before C9a of the second);
  - the second bundle plus a status of `alice-w` signed by `mallory` →
    `E_KEY_SNAPSHOT_CONFLICT` (S8 runs before the consents);
  - the third plus a checkpoint of `bob-x` by `witness-3` with `alg: "X"` →
    `E_UNSUPPORTED_ALG` (CP5 runs before S8);
  - the fourth, and a supplied log whose only element has the type
    `"warded.key-event.witness"` → `E_UNSUPPORTED_KEY_EVENT` (K1 notes a
    supplied element like one of the bundle, before CP5);
- both on one identity: the participants are `alice-x` and `bob-x`, with
  their inceptions and fresh checkpoints; the supplied key snapshot gives
  `alice-x`'s inception another `witnesses.threshold` (KC), and a checkpoint
  of hers has an unknown head → `E_KEY_SNAPSHOT_CONFLICT` (KS0), `alice-x`
  missing, her report in the null form and no `key_freshness` entry for her,
  since `Witnesses(X)` is none under a conflict (RFC-0002 §6.4); `bob-x`'s
  consent counts, `key_revocation: "fresh"`.

The verification time (`agreement/`; RFC-0004 §9.1, RFC-0002 §7.6), 7
vectors. The vectors of one item have the same bundle and the same supplied
files, byte for byte, and differ in `verification_time`:

- INVALID does not depend on it: the first bundle of the two conflicts with
  `witness-1`'s checkpoint of `bob-x` a second time → INVALID
  `E_DUPLICATE_CHECKPOINT` (CP3), at the usual time and in 2031; the bundle
  of the fixed checkpoint of "Required coverage for M6 witnesses", VALID on
  its own, with a supplied log that holds only the takeover rotation of
  `alice-x` → INVALID `E_KEL_AUTHORITY` (K9), at both times (four vectors);
- freshness does: the participants are `alice-x` and `bob-x`; the snapshot
  of `alice-x`'s inception and a log with her witnessed rotation 1 are
  supplied, and the bundle has neither. It holds `bob-x`'s inception, the
  fresh checkpoints of her rotation, and checkpoints of his inception by
  `witness-1` and by `witness-2`, each at `2026-12-08T10:30:00Z` and at
  `2026-12-08T11:30:00Z`. Verified at `2026-12-09T11:00:00Z` → VALID, both
  `"fresh"`; one second later → INDETERMINATE `E_KEY_STATE_STALE`, `alice-x`
  missing and `"stale"`, `bob-x`'s consent counted; at
  `2026-12-08T11:29:59Z`, before the second checkpoint of her rotation was
  issued → the same, with `bob-x`'s earlier `witnessed_at` (three vectors).
  `identities`, `key_basis` and `key_snapshots` are equal at the three
  times.

Continuity (`agreement/`; RFC-0004 §4.1, RFC-0002 §5.12), one vector named
`NNN-cont-…` that names the fixture F3 in `fixture`: the VALID vector of
"continuity with witnesses" without its `key_events`, and the snapshots of
these key events, up to the witnessed rotation 1 of `alice-w` and of
`bob-w`, supplied → its result, but for `key_snapshots`, which lists both.

Negotiations (`negotiation/`; RFC-0005 §9.1, §9.5, §9.8, §11.3), 3 vectors:
two founders join, and the second, `bob-x`, proposes a version between
them, embedded with both consents:

- two conflicts, met by each run in its own order: the founders are
  `alice-w` and `bob-x`; the outer `key_events` and those of the embedded
  bundle hold the takeover rotation of `alice-w`, whose inception is known
  only from the supplied snapshot, and `bob-x`'s inception; the embedded
  bundle holds `bob-x`'s consent first, his fresh checkpoints and one with
  an unknown head → outer INDETERMINATE `E_KEY_SNAPSHOT_CONFLICT` (V9: the
  outer record reads no checkpoint), `alice-w` no member; the candidate
  PENDING, its `result` INDETERMINATE `E_KEY_STATE_CONFLICT`; the snapshot
  listed in both results;
- only the embedded run reads the verification time: the founders are
  `alice-x`, whose inception is known only from the supplied snapshot, and
  `bob-x`; the embedded bundle holds the fresh checkpoints of her inception
  and, for his, checkpoints of the same two witnesses at
  `2026-12-08T11:30:00Z`. Verified at `2026-12-09T11:00:00Z` → VALID,
  RESOLVED, the candidate ACCEPTED; one second later → VALID,
  UNDER_DISCUSSION, the candidate PENDING, its `result` INDETERMINATE
  `E_KEY_STATE_STALE`; no outer member but `state` and `candidates` changes
  (two vectors).

Requests (`request/`; RFC-0007 §8.1, §8.5, §8.7, §8.8, §9.2), 6 vectors. The
root is issued by `alice-x` as in "Required coverage for M6 witnesses":

- two conflicts: `key_events` holds her inception and the takeover rotation
  of `bob-w`, whose inception is known only from the supplied snapshot;
  `witness-2`'s checkpoint of `alice-x` has an unknown head, and a status of
  `bob-w` is signed by `mallory` → `E_KEY_SNAPSHOT_CONFLICT` (S8 runs before
  QT), `owner` set, `authority: null`, `bob-w`'s report in the null form,
  `alice-x`'s entry `"conflict"`;
- two conflicts in the embedded bundle only: the request is bound to a
  version between `alice-x` and `bob-w`, whose bundle holds the two
  conflicts of the item above, without the status, and `alice-x`'s consent
  first → `E_AGREEMENT_UNCONFIRMED`, `agreement` `{"verdict":
  "INDETERMINATE", "error": "E_KEY_STATE_CONFLICT", …}` (C9b of the first
  consent), the chain counted (`key_revocation: "fresh"`), and
  `key_snapshots: []`: the run of the request bundle judges no identity that
  the snapshot summarizes. `agreement.key_snapshots` lists it;
- freshness follows the verification time: her inception is known only from
  the supplied snapshot, and `witness-1`'s checkpoint of it is exactly
  `max_age` seconds old → VALID, one second later → INDETERMINATE
  `E_KEY_STATE_STALE`, the chain not counted (two vectors);
- INVALID does not: `witness-1`'s checkpoint a second time →
  `E_DUPLICATE_CHECKPOINT` (CP3), at the usual time and in 2031 (two
  vectors).

The generator's coverage test checks this list mechanically: one named
vector per item, both ways, with its verdict and first code; which vectors
are one input at two times; and which members of their results differ. The
names start with `x-`, but for the continuity vector.

Cross-checks: those of the lists above apply to these vectors, results of
embedded runs and their `key_freshness` and `key_snapshots` included. The
properties of "Required coverage for M6 key snapshots" hold for them like
for any other vector.

## Test identities

Test keys are derived deterministically by the generator:
`seed = SHA-256("warded test vector key: " || name)`, used as the Ed25519
private key seed. Names: `alice`, `agent-a`, `agent-b`, `agent-c`, `bob`,
`charlie`, `dave`, `mallory`, for M2b `alice-op-1`, `alice-op-2`, …,
`alice-rot-1`, `alice-rot-2`, …, `bob-op-1`, …, `bob-rot-1`, … and
`mallory-op` (another identity that a vector needs follows the same
pattern), and for M6 `witness-1` to `witness-4`.
M3 vectors use the same names (`charlie` is the invited newcomer, `mallory`
the outsider). M4 vectors add `dave` (a member who is not a party to
`Vres`, and the actor a stale-key amendment adds) and `agent-c`
(`charlie`'s delegate, a party to nothing). M2b vectors add the op keys
(`-op-`) and rotation keys (`-rot-`) of the `did:warded` identities
`alice-w` and `bob-w`, and `mallory-op`, a key that no key event of those
identities contains; `alice-op-5` to `alice-op-16`, listed after them in
`keys.json`, are the further op keys of the log that declares 16 keys. A
`did:warded` identifier depends on an inception event, not on a name:
the generator builds the inceptions of `alice-w` and `bob-w` with fixed
nonces, like every other nonce, and the fixed identity vector quotes the
resulting identifier; `keys.json` lists `did:key` identifiers only.
M5 vectors add `server-g` and `server-h`, the identifiers of two resource
servers, which sign nothing; `keys.json` lists them.
M6 vectors add `witness-1` to `witness-4`, listed last in `keys.json`,
which sign witness checkpoints (and, in the two `keys/` vectors on a
former witness, a rotation whose op key is `witness-1`), and the
identities `alice-x` and `bob-x`. These have the op and rotation keys of
`alice-w` and `bob-w`, but witnessed inceptions with their own fixed
nonces, so they are other identities with other identifiers. The key
snapshot vectors of M6 add no name to `keys.json`: `mallory-rot-1` follows
the pattern above, and the 17 identities of the vectors that count key
snapshots have the op key `alice-op-1`, the rotation key `alice-rot-1` and
inceptions with their own nonces.
(`agent-b` is added for M2 chains; keys of the other
names are unchanged because each key depends only on its own name.) A
chain longer than two links alternates audiences between `agent-a` and
`agent-b`, which RFC-0003 §6 allows. The founder-limit vectors
(`limit-32-founders`, `limit-33-founders`) add founders whose keys are
derived by the same rule from the names `founder-00`, `founder-01`, …;
they sign nothing and are not listed in `keys.json`.
**These private keys are public knowledge. Never use them for anything but
tests.** `keys.json` lists the corresponding `did:key` identifiers.

## Regenerating

Vectors are produced by `protocol/internal/vectorgen` and are deterministic
(Ed25519 signatures are deterministic; nonces and times are fixed). CI
regenerates them and fails if the committed files differ.

```sh
cd protocol && go run ./internal/vectorgen -out ../testvectors
```

Hand-crafted adversarial inputs (malleated signatures, invalid UTF-8, ...)
are produced by the same generator, so every byte of every vector can be
reproduced. The continuity fixtures are the only files that the generator
reads instead of writing: it takes them from `<out>/continuity/warded-0.7`,
or from the directory given with `-continuity <dir>`, checks them against
their `manifest.json`, stops if any byte differs, and writes nothing there
("Continuity fixtures").

The generator MAY contain a minimal Edwards25519 point-arithmetic helper
(`math/big`), used **only** to build adversarial inputs such as mixed-order
keys and `R + T8`. This helper MUST NOT be imported by any verifier code. The
rule against custom curve arithmetic (RFC-0006 §6.1) applies to signing and
verification, not to building invalid test inputs.

`keys.json` has the form `{ "<name>": "<did:key>" }`.
