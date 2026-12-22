# RFC-0003 — Delegation and Verifiable Revocation (M2, M5)

| | |
|---|---|
| Status | Draft (normative for milestones M2 to M6, M2b and M2b.1; called by RFC-0004, inside RFC-0005, and by RFC-0007) |
| Protocol version | `warded/0.8` (see §15 for the changes of each version) |
| License | CC-BY-4.0 (see `spec/LICENSE`) |
| Related | RFC-0002 (identity, key events, witness checkpoints, key snapshots), RFC-0004 (agreements, validation algorithm), RFC-0005 (negotiation), RFC-0006 (canonical JSON, time arithmetic, signatures), RFC-0007 (resource requests), ADR-0005, ADR-0008 (decision D2: exact-version scope), ADR-0009 (identity rotation and recovery), ADR-0010 (resource delegations and requests), ADR-0011 (agreement continuity), ADR-0012 (witness checkpoints), ADR-0013 (key snapshots and supplied key history) |

Key words as in RFC 2119 / RFC 8174.

## 1. Scope

M2 lets an actor (the **principal**) authorize another actor (a
**delegate**, typically a software agent) to consent to an agreement on the
principal's behalf, and lets the principal revoke that authority in a way any
verifier can check offline. M5 uses the same objects to let the owner of a
resource authorize an agent to ask a resource server for operations on it:
a **resource delegation** is a delegation with the members `servers` and
`resources` (§4.1, §7.8), and RFC-0007 defines the signed request that uses
it. A delegation of either kind is issued, attenuated, revoked and kept
fresh in the same way, and one revocation status can revoke delegations of
both kinds (§8); the kind of a chain is fixed by its root, so a consent
delegation never authorizes a request and a resource delegation never
authorizes a consent (§7.8).

This document defines:

- the **delegation** object: one signed, attenuating link of authority (§4),
  of one of two kinds, consent or resource (§4.1);
- the **revocation status** object: a signed statement by an issuer of which
  of its delegations are active and which are revoked (§5);
- their identifiers and domain tags (§6);
- caveats and their attenuation (§7);
- revocation semantics (§8) and freshness semantics (§9);
- **VerifyChain**, the normative sub-procedure that decides whether a
  delegated consent counts (§10). RFC-0004 §8.7 calls it as steps C10–C15,
  and RFC-0007 §8 reuses steps C10, C12, C14 and C15 for requests;
- what a VALID result means, and does not mean, for a delegated consent
  (§11).

Where these objects sit in a bundle, the order in which they are validated
(steps D1–D9, S1–S8) and the result object are defined by RFC-0004, and by
RFC-0007 for request bundles. This document and RFC-0004 together form one
algorithm; neither is complete alone.

Out of scope:

- revocation, rotation and recovery of **identity keys**, which RFC-0002
  defines for `did:warded` identities (M2b). The revocation of this
  document applies to delegations only (§11.4);
- delegation of anything other than consent to an agreement and, through
  resource delegations, requests to a resource server (RFC-0007). In a
  consent delegation, actions other than `agreement.consent` may be written
  and are attenuated, but grant nothing (§7.1). What a resource action
  allows is defined by the profile of the server that executes it, not by
  this document (RFC-0007 §7). External capability formats (UCAN, Biscuit
  and others) are not accepted (ADR-0010). A standalone result for consent
  authority is deferred (ADR-0005);
- revocation of a link by anyone other than its own issuer (ancestor
  revocation), and a `subject` member naming the original principal;
- evidence of time (trusted timestamps, receipts). Until it exists, delegated
  consents are weaker than self-signed consents (§11.3).

## 2. Concepts

- **Delegation** (or **link**): a statement signed by its `issuer` granting
  its `audience` the authority described by its caveats, within a validity
  window. Its identifier is `delegation_id` (§6).
- **Chain**: a sequence of links `chain[0] … chain[n-1]`, 1 ≤ n ≤ 8, from
  **root** (`chain[0]`) to **leaf** (`chain[n-1]`), where each non-root link
  names its predecessor in `parent`. The root has no `parent`.
- **Principal**: the root's issuer. For a delegated consent it MUST be the
  consenting participant (C11); for a request it is the **owner** that
  RFC-0007 reports, which the resource server checks (RFC-0007 §11.2). It
  may be a `did:key` or a `did:warded` identity (RFC-0002); every other
  issuer in a chain is the audience of the previous link, hence a
  `did:key`.
- **Delegate**: the leaf's audience. For a delegated consent it MUST be the
  key that signed the consent (C11); for a request, the key that signed the
  request (RFC-0007 step C11).
- **Kind**: a delegation with the member `servers` is a **resource
  delegation**; a delegation without it is a **consent delegation**
  (§4.1). Every link of a chain has the kind of its root (§7.8, C12). Only
  a consent chain can make a consent count (C13), and only a resource chain
  can authorize a request (RFC-0007 step QS).
- **Delegated consent**: a consent envelope (RFC-0004 §6) whose payload
  carries `authority`, the `delegation_id` of the leaf.
- **Revocation status** (or **status**): a statement signed by its `issuer`
  listing ids of delegations it issued, as `active` or `revoked`, at a
  declared time `issued_at`.
- **Usable**: a delegation or status that passed every step of RFC-0004
  §8.5 (D1–D9) or §8.6 (S1–S8). An object is **unusable** if its `alg` is
  not `Ed25519` (D6, S5), or if its issuer is a `did:warded` and the key
  that signed it is not judged ok against the presented key events (D9, S8,
  RFC-0002 §7.1). Any other failure makes the bundle INVALID, so no other
  kind of unusable object exists. A delegation unusable at D9 is not noted
  there: it carries its key-state code, which C10 notes when a chain
  reaches it. A status unusable at S8 is noted only if its key is outside
  its issuer's presented chain; otherwise its `revoked` list still counts
  for the delegations that the same key signed (§8).

## 3. General rules

The general rules of RFC-0004 §3 apply to every object of this document:
`warded-json-v1` input, closed objects (a member not listed for that object
in §4.1, §4.2, §5.1 or §5.2 is `E_SCHEMA`, even if it is listed for another
object),
pattern semantics of RFC-0006 §4.0, no `null` values, byte lengths after
escape decoding, and "unique" meaning no two equal elements (strings compared
exactly).

Formats (`b64url`, `hashref`, `timestamp`) are those of RFC-0006 §4.1; actor
identifiers are those of RFC-0002 §3.3: a `did:key` or a `did:warded`.
"Syntax rules" are RFC-0002 §3.1 rules 1–4 for a `did:key` and rule W1
(RFC-0002 §3.2) for a `did:warded` (`E_SCHEMA`); "key validity rules" are
rules 5–6, which apply to `did:key` values only (`E_KEY`). In a member that
allows only `did:key`, a `did:warded` value is `E_SCHEMA`.

Time comparisons written `t1 < t2`, `t1 <= t2` or `t1 >= t2` between two
`timestamp` strings are byte-order string comparisons, which equal
chronological order (RFC-0006 §4.1). Arithmetic on time uses the integer
function `secs()` of RFC-0006 §4.2 and nothing else.

## 4. Delegation object

### 4.1 Payload

A consent delegation:

```json
{
  "type": "warded.delegation",
  "spec": "warded/0.8",
  "issuer": "did:key:z6Mk...alice",
  "audience": "did:key:z6Mk...agent",
  "nonce": "q83vEjRWeJCrze8SNFZ4kA",
  "actions": ["agreement.consent"],
  "roles": ["resource-owner"],
  "agreements": ["sha256:…"],
  "counterparties": ["did:key:z6Mk...bob"],
  "commitments": "none",
  "delegate": 0,
  "validity": { "not_before": "2026-12-08T00:00:00Z", "not_after": "2027-01-08T00:00:00Z" },
  "revocation": { "check": "status", "max_age": 86400 }
}
```

A resource delegation (M5, §7.8; the actions and resource identifiers are
those of the warded-mcp profile, ADR-0010, and mean nothing to a
verifier):

```json
{
  "type": "warded.delegation",
  "spec": "warded/0.8",
  "issuer": "did:key:z6Mk...alice",
  "audience": "did:key:z6Mk...assistant",
  "nonce": "Xb4m0Qk2Ld9sV7tWc1Ry5g",
  "actions": ["msg.read", "msg.send"],
  "servers": ["did:key:z6Mk...gateway"],
  "resources": ["wa:12025550123@s.whatsapp.net", "wa:184467440737095@lid"],
  "delegate": 0,
  "validity": { "not_before": "2026-12-10T09:00:00Z", "not_after": "2026-12-10T10:00:00Z" },
  "revocation": { "check": "status", "max_age": 3600 }
}
```

A non-root link of either kind additionally carries `"parent": "sha256:…"`.

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.delegation"` |
| `spec` | yes | exactly `"warded/0.8"` |
| `issuer` | yes | actor identifier (RFC-0002 §3.3): a `did:key` or a `did:warded`. The actor granting authority. |
| `audience` | yes | a `did:key` (RFC-0002 §2.1), different from `issuer` (string comparison). The key receiving authority. A `did:warded` audience is `E_SCHEMA` in `warded/0.8` (RFC-0002 §3.3). |
| `nonce` | yes | `b64url` decoding to 16–64 bytes. Chosen at random (≥ 128 bits of entropy) by the issuer, so that two otherwise identical grants get distinct identifiers and can be revoked separately. |
| `actions` | yes | array of 1–16 unique strings, each matching `^[a-z][a-z0-9-]{0,62}(\.[a-z][a-z0-9-]{0,62}){0,3}$` (§7.1) |
| `roles` | kind | array of 1–16 unique strings, each matching the role pattern `^[a-z][a-z0-9-]{0,62}$` (RFC-0004 §4) (§7.2). Required on a consent delegation, absent on a resource delegation. |
| `servers` | kind | array of 1–8 unique strings, each satisfying the syntax rules (§3), either form: the resource servers that may act on requests made under this link (§7.8). Present on a resource delegation only; its presence is what makes a delegation a resource delegation. |
| `resources` | kind | array of 1–64 unique resource identifiers, each matching `^[a-z][a-z0-9-]{0,15}:[!-~]{1,256}$` (RFC-0007 §4.1) (§7.8). Present if and only if `servers` is. |
| `agreements` | no | array of 1–16 unique `hashref`: agreement `version_id`s (§7.3) |
| `counterparties` | no | array of 1–16 unique strings, each satisfying the syntax rules (§3), either form (§7.4). On a resource delegation, exactly one string, present if and only if `agreements` is. |
| `commitments` | no | exactly the string `"none"` (§7.5). Absent on a resource delegation. |
| `delegate` | yes | integer, 0 ≤ `delegate` ≤ 7. The number of further links that may follow this one (§7.6). |
| `parent` | no | `hashref`. The `delegation_id` of the preceding link. Absent on a root. |
| `validity` | yes | object with exactly the members `not_before` and `not_after`, both required, each a `timestamp`. `not_before` is inclusive, `not_after` exclusive. |
| `revocation` | yes | object, exactly one of the two forms below |

"kind" in the second column: required or forbidden according to the kind
of the delegation (kind rule, below).

`revocation` forms:

| Form | Rule |
|---|---|
| `{ "check": "status", "max_age": N }` | exactly these two members; `N` an integer, 60 ≤ `N` ≤ 31536000 (seconds). The link counts only while a fresh status lists it as active (§9). |
| `{ "check": "none" }` | exactly this one member. The link needs no status to count (no freshness check), but it can still be revoked: a usable status from its issuer listing it in `revoked` makes it `E_REVOKED` (§8, C14). Its window MUST be at most 86400 seconds long (checked at RFC-0004 step D3). |

Schema notes (all checked at RFC-0004 step D1, all `E_SCHEMA`):

- An empty `actions`, `roles`, `servers`, `resources`, `agreements` or
  `counterparties` array is `E_SCHEMA`. An absent optional caveat means "no
  restriction of this kind"; an empty one is not a way to express anything.
- **Kind rule.** `servers` and `resources` are both present or both absent.
  A delegation with them is a **resource delegation**: it has no `roles`
  and no `commitments`; none of its `actions` is in the `agreement`
  namespace (an action whose first segment, the part before the first `.`
  or the whole string if it has none, is `agreement`: the action
  `agreement` itself, `agreement.consent` and any other action beginning
  with `agreement.`); and it has
  `counterparties` if and only if it has `agreements`, in which case
  `counterparties` has exactly one element. A delegation without them is a
  **consent delegation** and has `roles`. Any other combination is
  `E_SCHEMA`.
- `issuer == audience` is `E_SCHEMA`, and so is a `did:warded` `audience`.
- A `revocation` object with `check` other than `"status"` or `"none"`, with
  `max_age` on a `"none"` link, or without `max_age` on a `"status"` link is
  `E_SCHEMA`.
- `counterparties` entries are checked for syntax only. Their key validity
  (rules 5–6) is not checked: they are only compared, as strings, with
  participant identifiers (whose `did:key` keys were checked at RFC-0004
  step A3). A `did:warded` entry matches only the same `did:warded`
  participant, never one of its op keys, and a `did:key` entry never
  matches a `did:warded` participant (RFC-0002 §4).
- `servers` entries are likewise checked for syntax only, and only
  compared, as strings, with the `server` of a request (RFC-0007 step QS):
  a server never signs anything in `warded/0.8`.
- Resource identifiers are opaque and compared as strings: no case
  folding, normalization, prefix, wildcard or hierarchy exists (§7.8).
- `issued_at` does not exist on a delegation. A delegation carrying it is
  `E_SCHEMA`.
- A root link (no `parent`) of a consent delegation MUST have `agreements`
  or `counterparties`, or both; a root with neither is `E_SCHEMA`. The root
  of a resource delegation always has `servers` and `resources`, which
  bound it. No delegation is open-ended: by attenuation (§7.3, §7.4, §7.8),
  every link below a root keeps the root's `agreements`, `counterparties`,
  `servers` and `resources` restrictions (ADR-0005, decision of
  2026-12-08; ADR-0010).

Not checked at D1: issuer (if a `did:key`) and audience key validity (D2),
`not_before < not_after` and the `check=none` window cap (D3), and whether
the signing key counts for a `did:warded` issuer (D5, D9).

### 4.2 Signed envelope

```json
{
  "payload": { …delegation payload… },
  "signature": { "alg": "Ed25519", "key": "did:key:z6Mk...alice", "value": "<86 b64url characters>" }
}
```

The envelope has exactly the members `payload` and `signature`; `signature`
has exactly `alg`, `key` and `value`, with the same rules as the consent
envelope (RFC-0004 §6.2): `alg` matches `^[A-Za-z0-9-]{1,32}$`, `key` is a
`did:key` (rules 1–4; a `did:warded` is `E_SCHEMA`), `value` matches
`^[A-Za-z0-9_-]{1,128}$`.

The signature is computed over `M("warded/v1/delegation", payload)`
(RFC-0006 §6.2) by `issuer`. For a `did:key` issuer, `signature.key` MUST
equal `payload.issuer` (D5). For a `did:warded` issuer, `signature.key` is
a key of the issuer, and the delegation is usable only if that key is
judged ok against the presented key events (D5, D9, RFC-0002 §7).

## 5. Revocation status object

### 5.1 Payload

```json
{
  "type": "warded.revocation-status",
  "spec": "warded/0.8",
  "issuer": "did:key:z6Mk...alice",
  "issued_at": "2026-12-08T09:00:00Z",
  "active": ["sha256:…"],
  "revoked": ["sha256:…"]
}
```

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.revocation-status"` |
| `spec` | yes | exactly `"warded/0.8"` |
| `issuer` | yes | actor identifier (RFC-0002 §3.3): a `did:key` or a `did:warded` |
| `issued_at` | yes | `timestamp`. A **declaration** by the issuer (AN-007); used only for freshness (§9). |
| `active` | yes | array of 0–256 unique `hashref` |
| `revoked` | yes | array of 0–256 unique `hashref` |

`active` and `revoked` MUST be disjoint: a `hashref` present in both is
`E_SCHEMA` (S1). Both may be empty. Ids in either list need not identify any
delegation in the bundle. A status does not distinguish the kinds of
delegation: one status can list consent and resource delegations of its
issuer together, and revokes each one it lists in `revoked` (§8).

### 5.2 Signed envelope

Same envelope shape and `signature` rules as §4.2. The signature is computed
over `M("warded/v1/revocation-status", payload)`, with the signer rule of
§4.2: `signature.key` equal to a `did:key` issuer (S4), or a key of a
`did:warded` issuer judged against the presented key events (S4, S8).

### 5.3 Issuer rules

These rules bind issuers. A verifier cannot check them and does not try; §8
and §9 are designed so that breaking them never turns a revoked link back into
a counted one.

- An issuer MUST NOT list in `active` an id it has listed in `revoked` in any
  status it has signed. Revocation is permanent.
- An issuer MUST durably persist its set of revoked ids, and MUST make it
  available to every device or process that signs statuses with its key
  (including after a restore from backup), **before** signing any further
  status. An issuer that loses or does not synchronize a revocation and
  keeps listing the id in `active` breaks the previous rule; verifiers cannot
  detect it, and the revocation is then effective only where the revoking
  status itself is in the bundle (§9, §12).
- An issuer MUST NOT sign a status whose `issued_at` is later than its own
  current time.
- An issuer MUST list in `active` or `revoked` only ids of delegations it
  issued itself. (Other ids are ignored by verifiers, §8, §9.)
- An issuer MAY sign a status that lists only part of its delegations, for
  example one status per relying party (§13). A status is **not** required to
  be cumulative.
- Assemblers and relying parties that merge statuses from several sources
  MUST deduplicate them by `status_id` (§6) before building a bundle;
  a repeated `status_id` makes the bundle INVALID (S3). A relying party MAY
  add statuses to a bundle it received: the bundle is not signed.
- A `did:warded` issuer that rotates SHOULD sign its later statuses with
  its current op key. A status signed by a key that the issuer later
  declares compromised no longer establishes freshness unless it is sealed
  (RFC-0002 §9.1), and its `revoked` list then applies only to the
  delegations that the same key signed (§8). After a hard rotation, the
  issuer seals or re-signs, with a key that counts, the genuine statuses
  of the declared key that revoke delegations signed by other keys.
- An issuer that stops an agent SHOULD revoke, in one status, every
  delegation it issued to that agent's key, of both kinds, and send that
  status to every relying party that holds one of them, resource servers
  included (RFC-0007 §11.1). Revoking only the resource delegations leaves
  the agent's consent authority in place, and the reverse.

## 6. Identifiers and tags

```
delegation_id = hashref("warded/v1/delegation-id",        payload)   (RFC-0006 §5)
status_id     = hashref("warded/v1/revocation-status-id", payload)   (RFC-0006 §5)
```

`payload` is the envelope's `payload` object, canonicalized with
`warded-jcs-v1`. The envelope (and therefore the signature) is not part of
the identifier: two envelopes with the same payload have the same id whatever
their signatures, which is why D4 and S3 run before the `alg` and signature
steps.

| Tag | Kind | Used for |
|---|---|---|
| `warded/v1/delegation-id` | hash (RFC-0006 §5) | `delegation_id` |
| `warded/v1/revocation-status-id` | hash (RFC-0006 §5) | `status_id` |
| `warded/v1/delegation` | signature (RFC-0006 §6.2) | delegation signatures |
| `warded/v1/revocation-status` | signature (RFC-0006 §6.2) | status signatures |

The `v1` in these tags names the hashing and signing construction, not the
protocol version: it stays `v1` under `warded/0.8`.

`parent` (§4.1), `authority` (RFC-0004 §6.1), and the entries of `active`
and `revoked` (§5.1) are `delegation_id` values. Because an id commits to the
whole payload, and each payload commits to its `parent`, the leaf id commits
to the whole chain. A chain cannot contain a cycle of ids (that would require
a SHA-256 preimage). Verifiers MUST NOT add cycle or repetition checks based
on actors: the same actor MAY appear several times in a chain (for example
A → B → A), subject only to `issuer != audience` on each link and to the
participant rule of §7.7.

## 7. Caveats and attenuation

Every caveat is compared by exact string equality; "subset" means set
inclusion under that equality. Caveats are enforced twice inside VerifyChain:
between every parent P and child C (attenuation, step C12, `E_AMPLIFICATION`)
and on the leaf against the consent being verified (scope, step C13,
`E_SCOPE`). Because attenuation holds on every pair, checking the leaf is
enough to bound what a chain grants: the leaf grants nothing its ancestors
did not. One scope rule is placed on the root instead: a delegated consent
to an agreement with `base` or `resolves` requires an `agreements` caveat
on `chain[0]` (§7.3, C13). A check of the leaf alone cannot establish it,
because a root without `agreements` lets its audience add that caveat to a
child.

The attenuation rules of this section apply to chains of both kinds. The
scope rules of §7.1 to §7.7 are those of a delegated consent (C13), and
apply to delegated consents only (RFC-0007 does not run them; a resource
leaf reached from a consent fails C13); the scope of a resource chain
against a request is RFC-0007 step QS, summarized in §7.8.

### 7.1 `actions`

- Attenuation: `C.actions ⊆ P.actions`.
- Scope: `"agreement.consent" ∈ leaf.actions`.

Actions are opaque strings. No prefix, wildcard, hierarchy or implication
semantics exist in any `warded/0.x` verifier: `"agreement"` does not imply
`"agreement.consent"`, and `"agreement.*"` is not a valid action (it fails
the pattern). In a consent delegation, `agreement.consent` is the only
action with a meaning in `warded/0.8`; other actions are attenuated but
grant nothing, in particular no access to any resource (§7.8). In a
resource delegation, an action names an operation of the servers listed
in `servers`, defined by their profile (RFC-0007 §7); the `agreement`
namespace (`agreement`, and every action beginning with `agreement.`) is
reserved for consent authority and is `E_SCHEMA` there (§4.1).

### 7.2 `roles`

- Required on every link of a consent chain; absent from every link of a
  resource chain (§4.1).
- Attenuation: `C.roles ⊆ P.roles`.
- Scope: the consent's `payload.role ∈ leaf.roles`. (RFC-0004 step C4 has
  already checked that `payload.role` is the participant's role in the
  agreement.)

### 7.3 `agreements`

- Attenuation: if P has `agreements`, C MUST have `agreements` and
  `C.agreements ⊆ P.agreements`. If P has none, C may have any or none.
- Root: a consent root has `agreements` or `counterparties`, or both
  (§4.1).
- Scope: if the leaf has `agreements`, the agreement's `version_id`
  (RFC-0004 §5) is in it.
- On a resource delegation, `agreements` **binds** the authority to one of
  the listed agreement versions instead (§7.8): a request made under the
  chain names one of them, and counts only while that version is VALID and
  within its validity period, with the owner and the counterparty among
  its participants (RFC-0007 step QA).
- Scope, amendments and resolutions: if the agreement has a `base` member
  (a version ≥ 2, RFC-0004 §10.2) or a `resolves` member (RFC-0004 §10.4),
  the **root** (the link issued by the participant itself) MUST have
  `agreements`. By the attenuation rule above, every later link then has
  `agreements`, each a subset of its parent's, and by the previous rule the
  leaf's contains the agreement's `version_id`; so every link of the chain
  lists that exact `version_id`.

Since `warded/0.5` the caveat is matched against `version_id`, not
`agreement_id` (ADR-0008, decision D2). For a version 1 the two are equal
(RFC-0004 §5), so the rule is unchanged for every agreement that existed
before amendments. A caveat therefore authorizes consent to **exact
versions** only: a delegation listing version 1 of an agreement does not
cover its version 2, whose `version_id` differs, and a delegation can
authorize consent to an amendment only once the amendment's bytes, hence
its `version_id`, exist. A chain whose root is restricted by
`counterparties` only, or whose root `agreements` caveat does not list the
exact version, can never authorize consent to an amendment or to a
resolution agreement, both of which can rewrite or waive the principal's
existing rights.

The requirement is on the root, not only on the leaf, because a root
without `agreements` lets its audience add any `agreements` caveat to a
child (attenuation above). If only the leaf had to list the version, a
delegate holding a `counterparties`-only root with `delegate` ≥ 1 could
issue a child to a second key it controls, listing an amendment or a
resolution the principal never saw, and the consent signed under that
child would count. Requiring the root, which only the principal signs,
makes the principal itself name the exact version.

A caveat covering "every future version of this agreement" cannot be
expressed in `warded/0.8`; a lineage-wide caveat is deferred (ADR-0008).
A carry-forward of an agreement made under an earlier protocol version
(RFC-0004 §10.2) is an amendment: it has `base`, so a delegated consent
to it needs a root whose `agreements` caveat names its exact
`version_id`. A delegation made under `warded/0.7` is `E_SCHEMA` under
`warded/0.8` (D1) and is re-issued, never re-minted (ADR-0011).
The entries of `agreements` are `hashref` values and are not checked to be
the identifiers of any particular kind of object; a value that is not the
`version_id` of the agreement being consented to simply does not match.

### 7.4 `counterparties`

- Attenuation: as `agreements` (if P has it, C has it and is a subset).
- Root: a consent root has `agreements` or `counterparties`, or both
  (§4.1).
- Scope: if the leaf has `counterparties`, every actor in
  `agreement.participants` other than the consent's `payload.participant`
  is in `leaf.counterparties`.
- On a resource delegation, `counterparties` is present exactly when
  `agreements` is, and names the one actor whose participation in the
  bound agreement the binding requires (RFC-0007 step QA). By attenuation,
  every link below a bound link names the same actor.

### 7.5 `commitments`

Consent delegations only (§4.1).

- Attenuation: if `P.commitments == "none"`, then `C.commitments == "none"`.
- Scope: if `leaf.commitments == "none"`, no element of
  `agreement.commitments` has `by == payload.participant`.

`"none"` forbids the delegate from accepting an agreement in which a
commitment is **attributed** (`by`) to the principal. It is a structural
check on the `by` member only: verifiers do not interpret text, and
obligations on the principal described in `title`, `intent` or the `text` of
another participant's commitment are not detected (§12).

### 7.6 `delegate`

- Attenuation: `P.delegate >= 1` and `C.delegate <= P.delegate - 1`.
- No scope check: the leaf's `delegate` value is not used.

`delegate = 0` forbids any further link. Since `delegate` starts at most at 7
and strictly decreases, no attenuating chain is longer than 8 links; C10
enforces the same bound earlier, without reading `delegate`.

### 7.7 Fixed rules (not caveats)

- Validity attenuation: `C.validity.not_before >= P.validity.not_before`
  and `C.validity.not_after <= P.validity.not_after` (C12,
  `E_AMPLIFICATION`).
- No link audience is a participant (C13, `E_SCOPE`, delegated consents
  only; RFC-0007 does not run it): for every link L of the chain,
  `L.audience` is not an actor of `agreement.participants`. This
  forbids an agent from consenting for a principal in an agreement in which
  the agent itself, or any intermediate delegate, is also a party, which would
  let it negotiate with itself on the principal's behalf. The maintainer
  confirmed this rule against the MVP actor layout on 2026-12-08 (ADR-0005);
  relaxing it requires a new `spec` value.
- No link audience is an op key of a participant (C14a, `E_PARTY_KEY`,
  since `warded/0.6`, delegated consents only; RFC-0007 does not run it):
  for every link L, `L.audience` is not in `OpKeys(p)` (RFC-0002 §6.4)
  for any `did:warded` participant `p`. An op key of a
  `did:warded` participant signs for that participant without delegation
  (RFC-0004 C9a), and cannot also act as a delegate in the same agreement.
  `OpKeys` holds only what the presented key events show: a withheld
  rotation can hide such a key, and an added one can reveal it. The
  outcome is therefore a note (INDETERMINATE), like every judgement
  relative to the presented key events, and not `E_SCOPE` (ADR-0009).
- These two rules compare identifiers and keys only. They do **not**
  prevent self-dealing through keys that are not parties: one delegate
  holding delegations from several participants of the same agreement may
  consent for all of them (dual agency), and a delegate may write an
  agreement whose counterparty is a key it controls and sign that
  counterparty's consent itself. Since every root carries `agreements` or
  `counterparties` (§4.1), the second case is possible only within those
  lists: a delegate cannot bind the principal to a counterparty key it
  creates unless the principal listed that key, or to an agreement it
  writes unless the principal listed its `version_id` (which a principal
  should do only after reading that exact version, §7.3). Dual agency
  remains possible and is visible in the result: the same `signer` appears
  in the `authority` entries of several participants (§12, ADR-0005).
- No attenuation rule applies to `revocation`: a `check=none` child of a
  `check=status` parent is allowed. It is still bounded: it lasts at most
  24 hours (step D3) and stops counting when the parent is revoked (C14) or stale
  (C15).

### 7.8 Kinds, `servers` and `resources` (`warded/0.7`)

A resource delegation (§4.1) authorizes requests to resource servers
(RFC-0007); a consent delegation authorizes consents. The two never mix:

- Kind: the kind of a chain is the kind of its root. Attenuation: P has
  `servers` if and only if C has `servers` (C12, `E_AMPLIFICATION`). A
  consent root can therefore never lead to a resource leaf, nor the
  reverse; by the kind rule of §4.1 the same holds for `resources` and
  `roles`.
- `servers`. Attenuation: if P has `servers`, `C.servers ⊆ P.servers`
  (C12). Scope: the request's `server` is in `leaf.servers` (RFC-0007 QS).
- `resources`. Attenuation: if P has `resources`, `C.resources ⊆
  P.resources` (C12). Scope: if the request names a `resource`, it is in
  `leaf.resources`; a request that names none concerns exactly the set
  `leaf.resources`, which the result reports (RFC-0007 QS, §9.2).
- `actions` (§7.1), `agreements` and `counterparties` (§7.3, §7.4),
  `delegate` (§7.6) and the validity window (§7.7) attenuate as on a
  consent chain. Scope: the request's `action` is in `leaf.actions`; the
  leaf has `agreements` exactly when the request names an `agreement`,
  which is then in `leaf.agreements` (RFC-0007 QS).
- A consent leaf fails request scope (RFC-0007 QS, `E_SCOPE`), and a
  resource leaf fails consent scope (C13, `E_SCOPE`).

A resource delegation authorizes each of its actions on each of its
resources, at each of its servers: request scope checks the action, the
resource and the server separately (RFC-0007 QS). To grant different
actions on different resources (for example reading one chat and sending
to another), an issuer issues separate delegations.

Resource identifiers are opaque (RFC-0007 §4.1, §7): a verifier compares
them as strings and gives them no other meaning. No prefix, wildcard,
hierarchy, alias or implication semantics exist: a resource with two
identifiers (for example a contact reachable under two addresses) is
granted only under the identifiers listed, and a server profile says which
to list. A resource delegation lists at most 64 resources, and a chain can
only narrow that list.

A resource delegation binds nothing about the resource's content or about
the arguments of an operation: per-call arguments are bound by the request
(RFC-0007 §4.3). Limits such as counts, rates or amounts are not caveats in
`warded/0.8`; a server applies its own (RFC-0007 §11.2).

## 8. Revocation semantics

Let `RevokedSet` be the set of pairs

```
RevokedSet = { (S.issuer, id) | id ∈ S.revoked, and the revoked list of S
               counts for id }
```

built after every status has been validated (RFC-0004 §8.6). The `revoked`
list of a status S counts:

- **in full**, for every id it lists, if S is usable;
- **for its own key only** if S was made unusable at S8 (its issuer is a
  `did:warded` and the key that signed it was not judged ok) while
  `InChain(S.issuer, S.signature.key)` holds, that is, the issuer's
  presented key events, or a supplied key snapshot, show that key as one of
  its op keys (RFC-0002 §7.3). It then counts for an id only if the bundle
  holds a delegation whose `delegation_id` is that id and whose
  `signature.key` equals `S.signature.key` (by RFC-0004 step D4, the bundle
  holds at most one delegation with that id);
- for nothing otherwise.

`RevokedSet` does not depend on the order of statuses or delegations, nor
on any `issued_at`, nor on `at`, nor on the witness checkpoints of the
bundle: a status of a witnessed issuer revokes whether or not its key state
is fresh (RFC-0002 §7.6). It does depend, through S8 and `InChain`, on the
key events of the bundle and on the supplied key history (RFC-0002 §6.6):
withholding, adding or supplying authentic key events can widen or narrow
it, and so turn a result into INVALID `E_REVOKED` or back (§12; RFC-0002
§9.3; ADR-0009, confirmation 12).

This asymmetry is deliberate (polarity, RFC-0002 §7.4). A revocation only
takes authority away, and a key can always withdraw what it granted, never
what other keys granted. A status signed by a key that the issuer's
rotation authority later declared compromised, or that was introduced on
a forked branch, therefore still revokes the delegations that this key
signed: a delegation signed by a stolen key can always be revoked, by that
key or by a key that counts, and the worst a thief of that key can do with
it is deny service for the delegations that key signed (§12). Such a
status no longer revokes delegations signed by other keys of the issuer:
the issuer seals or re-signs, with a key that counts, the genuine statuses
of a declared key that revoke such delegations (RFC-0002 §10; ADR-0009,
confirmation 10). A status signed by a key that the issuer's presented
key events do not contain (or with no inception presented) revokes
nothing: otherwise anyone could revoke a `did:warded` issuer's
delegations with a fresh key. Freshness, a positive statement, never comes
from an unusable status (§9).

A link L is **revoked** if and only if `(L.issuer, delegation_id(L)) ∈
RevokedSet`. Consequences:

- Revocation is a **union**: one status from the link's issuer whose
  `revoked` list counts for its id is enough, whatever other statuses
  say, whatever their `issued_at`, and whatever `at`.
- A status from any other issuer has no effect on L, even if it lists L's id.
  Only the issuer of a link can revoke that link. A principal revokes the
  whole authority it granted by revoking its root link; every link below it
  then fails C14.
- Ids in `revoked` that are not links of a chain reached from a consent, or
  from a request (RFC-0007), have no effect.
- A revoked link in a chain reached from a consent is `E_REVOKED` (C14),
  which is **INVALID**, and so is a revoked link in a chain reached from a
  request (RFC-0007 step C14). Because `RevokedSet` depends only on the
  bundle and on the supplied key history, so does this verdict (RFC-0004
  §9.1).
- Revocation is retroactive: it un-establishes every consent ever made
  through the link, including consents signed before the revocation
  (§11.2), and every request made through it, including requests already
  executed (RFC-0007 §12.4).
- A status revokes delegations of both kinds alike (§5.1): revoking the
  root of an agent's authority stops both its consents and its requests
  only if every root issued to that agent is listed.

Statuses unusable at S5 (unsupported `alg`) contribute nothing to
`RevokedSet`. Their presence already makes the result INDETERMINATE (S5), so
ignoring them cannot produce VALID. The same holds for a status unusable at
S8 whose key is not in its issuer's presented chain: its note makes the
result INDETERMINATE. A status unusable at S8 whose key is in that chain is
not noted: its `revoked` list counts for the delegations its key signed,
and the freshness it no longer gives is reported where a chain needs it
(C15, `E_REVOCATION_STALE`).

## 9. Freshness semantics

Freshness is a positive statement: a link with `check=status` counts only if
its issuer recently and explicitly said it is still active.

A link D with `D.revocation.check == "status"` is **fresh at `at`** if and
only if there exists a usable status S such that all of the following hold:

1. `S.issuer == D.issuer`;
2. `delegation_id(D) ∈ S.active`;
3. `S.issued_at <= at` (string comparison);
4. `secs(at) - D.revocation.max_age <= secs(S.issued_at)` (integer
   arithmetic, RFC-0006 §4.2).

Only usable statuses make a link fresh: a status unusable at S5 or S8
never does, even when its `revoked` list counts (§8).

Both bounds are inclusive: a status issued exactly at `at`, or exactly
`max_age` seconds before `at`, makes D fresh. The left side of condition 4
may be negative (for `at` near 0001-01-01T00:00:00Z); it is compared as a
signed integer. A link with `check=none` is neither fresh nor stale: step
C15.3 does not apply to it.

Properties:

- **A forgotten active id fails closed.** If an issuer omits an active D from
  a later status (pruning, a narrow status), D is simply not in that
  status's `active` list; D becomes stale once its last positive status is
  older than `max_age`, and is never "un-revoked".
- **A forgotten revocation does not fail closed.** If an issuer loses the
  fact that it revoked D (a second device that never learned of it, a
  restore from a backup made before it) and keeps listing D in `active`, it
  breaks §5.3. A bundle that contains the revoking status still yields
  `E_REVOKED` (union, §8); a bundle from which the revoking status is
  withheld keeps D fresh for as long as the issuer keeps signing such
  statuses, not only for `max_age`. §5.3 therefore requires issuers to
  persist and synchronize revocations before signing any status.
- **Withheld revocation is bounded by `max_age`** for issuers that follow
  §5.3. Whoever assembles a bundle can leave out a status that revokes D.
  Because the issuer stops listing D as active after revoking it (§5.3), the
  link becomes stale at most `max_age` seconds after the last status listing
  it as active.
- **Replay of an old status** is allowed within `max_age` and is visible: the
  result reports the `issued_at` used for each link (`status_times`,
  RFC-0004 §9.3).
- **No sequence numbers.** Statuses are not ordered. A verifier never compares
  two statuses with each other; it only checks each against D and `at`.

`issued_at` is a declaration. A status with an `issued_at` later than `at`
(condition 3) does not make D fresh at `at`; it is not an error.

## 10. VerifyChain

### 10.1 Signature

```
VerifyChain(participant, signer, context, delegations, statuses, checkpoints, at)
    → counted(entry) | uncounted | note X | fail X
```

Inputs:

- `participant`: the consent's `payload.participant`;
- `signer`: the consent's `signature.key`;
- `context`: the consent's `payload.authority` and `payload.role`, and the
  agreement's `version_id`, whether it has a `base` or a `resolves` member,
  its `participants[].actor` values and its `commitments`, and the op keys
  (`OpKeys`, RFC-0002 §6.4) of its `did:warded` participants, derived from
  the key events of the bundle and from the supplied key history;
- `delegations`: every delegation of the bundle, each with its
  `delegation_id`, its usable flag and, for a delegation unusable at D9,
  the key-state code recorded there (RFC-0004 §8.5);
- `statuses`: every revocation status of the bundle, each with its usable
  flag and, for a status unusable at S8, whether its `revoked` list counts
  for its own key (RFC-0004 §8.6), and `RevokedSet` (§8) derived from them
  and from the `signature.key` of each delegation. An implementation MAY
  compute `RevokedSet` once per bundle;
- `checkpoints`: the usable witness checkpoints of the bundle (RFC-0002
  §6.5). Only C15.2 reads them, with the derived state of the root's
  issuer (RFC-0002 §6.4), through `KeyFresh` (RFC-0002 §7.6);
- `at`: the verification time.

Outcomes:

- `counted(entry)`: the consent counts. `entry` is the authority entry of
  RFC-0004 §9.3: `participant`, `signer`, `chain` (the `delegation_id`
  values from root to leaf) and `status_times` (§10.3).
- `uncounted`: the consent does not count and no new reason is noted. This
  happens only when resolution reaches a delegation unusable at D6, whose
  `E_UNSUPPORTED_ALG` was already noted, so the result cannot be VALID. A
  delegation unusable at D9 was not noted there: resolution that reaches
  it returns `note X` with its recorded key-state code (C10).
- `note X`: the consent does not count; `X` is appended to the notes
  (INDETERMINATE reason).
- `fail X`: the bundle is INVALID with code `X`; the algorithm stops.

The caller (RFC-0004 step C9) invokes VerifyChain only for a consent whose
payload carries `authority` and whose envelope checks (C1–C9) all passed.

RFC-0007 does not call VerifyChain as a whole. For a request it runs C10,
C12 and C14 of §10.2 unchanged, its own steps in place of C11 (without the
participant clause) and C13 (request scope, QS), no C14a, and C15 as part
of its step QT (RFC-0007 §8.6, §8.8).

Steps C10 to C15 run in this order, with C14a after C14. Each of C10–C14a
is a **group** with a single error code (C10 has one INVALID code and
several INDETERMINATE codes, decided by the rule text): the order of checks
inside a group does not change the outcome, and an implementation MAY
evaluate them in any order. Groups C11–C14a are evaluated completely, in
this order, before C15. VerifyChain produces at most one note per consent.

### 10.2 Steps

- **C10. Resolve, from leaf to root.** Set `id = authority` and `collected =
  []`. For k = 1 to 8:
  1. Look up the delegation whose `delegation_id` equals `id` (unique by D4).
  2. If none exists: return **note `E_AUTHORITY_MISSING`**.
  3. If it exists and is unusable: return **note X** if it was made
     unusable at D9 with the key-state code X (RFC-0004 §8.5), and
     **uncounted** if it was made unusable at D6.
  4. Append it to `collected`. If it has no `parent` member, stop resolving.
  5. If k = 8 (it has a `parent`): return **fail `E_AUTHORITY_CHAIN`**,
     without looking that parent up.
  6. Set `id` to its `parent` and continue with k + 1.

  Let `chain` be `collected` reversed: `chain[0]` is the root, `chain[n-1]`
  the leaf, n ≤ 8.

- **C11. Shape.** If any of the following is false, return **fail
  `E_AUTHORITY_CHAIN`**:
  - `chain[0].issuer == participant`;
  - for every i in 1 … n-1: `chain[i].issuer == chain[i-1].audience`;
  - `chain[n-1].audience == signer`.

  (C10 already guarantees `chain[i].parent == delegation_id(chain[i-1])`.)

- **C12. Attenuation.** For every i in 1 … n-1, with `P = chain[i-1]` and
  `C = chain[i]`, if any of the following is false, return **fail
  `E_AMPLIFICATION`**:
  - P has `servers` if and only if C has `servers` (the kind of a chain is
    fixed by its root, §7.8);
  - `C.actions ⊆ P.actions`;
  - if P has `roles`: C has `roles` and `C.roles ⊆ P.roles`;
  - if P has `servers`: C has `servers` and `C.servers ⊆ P.servers`;
  - if P has `resources`: C has `resources` and `C.resources ⊆
    P.resources`;
  - if P has `agreements`: C has `agreements` and `C.agreements ⊆
    P.agreements`;
  - if P has `counterparties`: C has `counterparties` and
    `C.counterparties ⊆ P.counterparties`;
  - if `P.commitments == "none"`: `C.commitments == "none"`;
  - `P.delegate >= 1` and `C.delegate <= P.delegate - 1`;
  - `C.validity.not_before >= P.validity.not_before` and
    `C.validity.not_after <= P.validity.not_after`.

  A one-link chain has no pair and always passes C12.

- **C13. Leaf scope.** With `leaf = chain[n-1]`, if any of the following is
  false, return **fail `E_SCOPE`**:
  - `leaf` has no `servers`: a resource delegation never makes a consent
    count (§7.8);
  - `"agreement.consent" ∈ leaf.actions`;
  - `payload.role ∈ leaf.roles`;
  - if `leaf` has `agreements`: `version_id ∈ leaf.agreements`;
  - if the agreement has `base` or `resolves`: `chain[0]` (the root) has
    `agreements` (after C12, every link then has `agreements`, and by the
    previous clause each lists `version_id`, §7.3);
  - if `leaf` has `counterparties`: every participant actor other than
    `participant` is in `leaf.counterparties`;
  - if `leaf.commitments == "none"`: no commitment of the agreement has
    `by == participant`;
  - for every i in 0 … n-1: `chain[i].audience` is not a participant
    actor.

- **C14. Revocation.** If, for any i in 0 … n-1,
  `(chain[i].issuer, delegation_id(chain[i])) ∈ RevokedSet`, return **fail
  `E_REVOKED`**.

- **C14a. Party keys.** If, for any i in 0 … n-1, `chain[i].audience` is
  in `OpKeys(p)` (RFC-0002 §6.4) for any `did:warded` participant actor
  `p`, return **note `E_PARTY_KEY`** (§7.7).

- **C15. Time-dependent checks.** These are the only steps that read `at`.
  1. If `at < leaf.validity.not_before`, return **note
     `E_AUTHORITY_NOT_YET_VALID`**. Otherwise, if `at >=
     leaf.validity.not_after`, return **note `E_AUTHORITY_EXPIRED`**.
  2. If `chain[0].issuer` is a `did:warded`, compute
     `KeyFresh(chain[0].issuer, at)` (RFC-0002 §7.6). If it is stale,
     return **note `E_KEY_STATE_STALE`**; if it is conflict, return
     **note `E_KEY_STATE_CONFLICT`**; otherwise (unwitnessed or fresh)
     continue.
  3. For i = 0 … n-1: if `chain[i].revocation.check == "status"` and
     `chain[i]` is not fresh at `at` (§9), return **note
     `E_REVOCATION_STALE`**.
  4. Return **counted(entry)** (§10.3).

Checking only the leaf window in C15.1 is exact: after C12, the leaf window
lies inside every ancestor's window, so `at` is inside every link's window if
and only if it is inside the leaf's, and at most one of the two codes can
apply.

C15.2 examines the root's issuer only: every other issuer is the audience
of the previous link (C11, or RFC-0007 step C11), hence a `did:key`
(§4.1). It applies whatever `revocation.check` the links have, `none`
included. The statuses that make `chain[0]` fresh at C15.3 come from the
same issuer, whose key state C15.2 has already required to be fresh.

### 10.3 Authority entry

```json
{ "participant": "did:key:…", "signer": "did:key:…",
  "chain": ["sha256:root…", "…", "sha256:leaf…"],
  "status_times": ["2026-12-08T09:00:00Z", null] }
```

- `participant`, `signer`: as input.
- `chain`: `delegation_id(chain[0]) … delegation_id(chain[n-1])`.
- `status_times`: an array of the same length as `chain`. `status_times[i]`
  is `null` if `chain[i].revocation.check == "none"`; otherwise it is the
  greatest `issued_at` (string order; equal strings are the same value) among
  the usable statuses that make `chain[i]` fresh at `at` (§9 conditions 1–4).
  At step C15.4 that set is non-empty for every `check=status` link.

### 10.4 Determinism

- C10–C14a depend only on the bundle and the supplied key history (RFC-0002
  §6.6), and never read a witness checkpoint; C15 is the only part that
  depends on `at`, and it only notes. Hence `E_AUTHORITY_CHAIN`,
  `E_AMPLIFICATION`, `E_SCOPE`, `E_REVOKED` and `E_PARTY_KEY` never depend
  on `at` (RFC-0004 §9.1), and the C15 codes, `E_KEY_STATE_STALE` and
  `E_KEY_STATE_CONFLICT` included, are INDETERMINATE, never INVALID.
- Every group has one code and the groups run in a fixed order, so every
  conforming verifier returns the same outcome for the same inputs.
- C10 stops at the first missing or unusable link counted from the leaf. A
  defect higher in the chain (for example amplification between links that
  were not all found) is not reported: the outcome is the C10 note, or
  `uncounted`.

## 11. Meaning of a VALID result for delegated consent

For a request made under a resource delegation, RFC-0007 §12 states what a
VALID result establishes and what it does not; the revocation, freshness
and identity-key rules of this section apply to it in the same way.

### 11.1 What VALID establishes

For each participant whose consent is delegated, a VALID result (RFC-0004
§9.1) establishes, from the bundle, the supplied key history and `at`
alone, that:

- the participant signed the root of a chain of at most 8 delegations
  (with its own key for a `did:key`; for a `did:warded`, with a key judged
  ok against the presented key events, RFC-0002 §7.1), each signed by its
  issuer and each issued by the audience of the previous one;
- the key that signed the consent is the audience of the leaf;
- each link grants no more than its parent (actions, roles, agreements,
  counterparties, commitments, delegation depth, validity window);
- the leaf authorizes `agreement.consent`, in this role, for this exact
  agreement version (if it lists `agreements`; for an amendment or a
  resolution agreement, every link lists it, starting with the root signed
  by the participant itself),
  with these counterparties and (if restricted) no commitment by the
  participant; no delegate in the chain is a participant, nor an op key
  that the presented key events show for a `did:warded` participant;
- no status in the bundle from a link's issuer revokes that link;
- `at` is within every link's validity window;
- every `check=status` link is listed as active by its issuer in a status
  declared no later than `at` and no earlier than `max_age` seconds before
  `at`;
- if the participant is a witnessed `did:warded` identity, a threshold of
  the witnesses it designated vouch, at most the maximum age it chose
  before `at`, for key events that the bundle or the supplied key history
  holds, and no checkpoint in the bundle by one of them, dated at or before
  `at`, names a key event that both lack (C15.2, RFC-0002 §7.6 and §9.1).

The result reports which consents were delegated (`authority`), through which
chain, with which status times, whether any link was unchecked
(`delegation_revocation`), and the freshness of each witnessed identity
(`key_freshness`).

### 11.2 What VALID does not establish

- **Not that the consent was signed while the authority was valid.** The
  consent's `signed_at` is a declaration and is not compared with link
  windows. A delegate whose authority has expired can sign with a backdated
  `signed_at`. The window checks apply to `at` only.
- **Not that no revocation exists elsewhere.** Only statuses in the bundle are
  considered. Freshness bounds how old the newest positive status may be
  (`max_age`); it does not prove that no newer revoking status exists.
- **Not durability.** Revocation is retroactive (§8): once a status revoking a
  link is added to the bundle, every consent made through that link stops
  counting, including consents signed long before. Likewise, after the leaf
  window ends or the statuses age past `max_age`, the same bundle verified at
  a later `at` is INDETERMINATE. Verifying with an earlier `at` is not
  historical verification: revocation still applies whatever `at`, and
  `signed_at` is still unverified.
- **Not that no key was compromised.** See §11.4 and RFC-0002 §9.
- **Not legal agency.** The chain shows cryptographic authorization by keys,
  not that the principal is legally bound by its agent.

### 11.3 Revocation, withdrawal, expiration and termination (principle 3.4)

`warded/0.8` distinguishes:

| Event | What it acts on | Effect on a verification |
|---|---|---|
| **Revocation** | one delegation, by its issuer, through a status (§8) | INVALID `E_REVOKED` for every bundle that contains the revoking status and a consent made through the link, and for every request bundle that contains it and a request made through the link (RFC-0007); retroactive |
| **Staleness** | one `check=status` delegation with no recent positive status (§9) | INDETERMINATE `E_REVOCATION_STALE` |
| **Expiration** | one delegation whose window has ended at `at` | INDETERMINATE `E_AUTHORITY_EXPIRED` |
| **Declared key compromise** | one op key of a `did:warded` identity, by the identity's rotation keys, through a hard rotation (RFC-0002 §5.3) | INDETERMINATE `E_KEY_COMPROMISED` for every consent that key signed for the identity, every consent whose chain reaches a delegation that key signed, and every request whose chain reaches a delegation that key signed (RFC-0007 C10), unless that statement is sealed or re-signed, in every run that has the declaration, from its bundle or from the supplied key history (RFC-0004 C9a; D9 and C10); its statuses no longer give freshness (S8, then `E_REVOCATION_STALE` at C15 where a chain needs them), and their `revoked` lists still apply, but only to the delegations that key signed unless the status is sealed or re-signed (§8); retroactive |
| **Stale key state** | a witnessed `did:warded` identity whose designated witnesses do not vouch recently enough for the key events presented, or one of which vouches for a key event that is not presented (RFC-0002 §7.6) | INDETERMINATE `E_KEY_STATE_STALE` or `E_KEY_STATE_CONFLICT` for every consent that the identity signed, every consent whose chain it issued and every request whose chain it issued, at that `at` (RFC-0004 C9b; C15.2); its revocations keep counting (§8). Fresh checkpoints, or the missing key events, lift it |
| **Withdrawal** of consent from an agreement | not defined in `warded/0.8` (an RFC-0005 `withdraw` event withdraws a proposal, never a consent; lifecycle, EPIC 5) | none |
| **Termination** of an agreement | not defined in `warded/0.8` | none |

Revoking a delegation is not withdrawing a consent. A self-signed consent
cannot be revoked by any `warded/0.8` mechanism. It can, however, stop
counting if it was made for a `did:warded` participant and the
participant's rotation keys declare the signing key compromised without
sealing it (repudiation, possible and visible in the result's
`identities`: RFC-0002 §9.2). A delegated consent,
however, is established only as long as the chain behind it stands:
revocation un-establishes it retroactively. No deterministic, anchor-free
mechanism separates "the agent's authority was revoked after it consented"
from "the agent consented without authority". Until evidence of time or
countersigned consent receipts exist (ADR-0005, decision of 2026-12-08 on
retroactive revocation), delegated
consents are weaker than self-signed ones. A relying party that needs durable
acceptance SHOULD require the principal's own consent.

### 11.4 Identity keys (M2b)

The revocation of this document covers delegations only, never identity
keys. Identity keys are handled by RFC-0002:

- A `did:key` issuer can neither rotate nor declare a compromise. A party
  holding its private key can mint delegations and statuses for it,
  including statuses that list links as active, and nothing detects that.
  A result whose counted participants include a `did:key` carries
  `"key_revocation": "unsupported"` (RFC-0004 §9.3) so that this limit
  stays explicit (NEG-010). Delegates are not considered: the compromise
  of a delegate's key is handled by revoking its delegation, and is
  reported by `delegation_revocation` (RFC-0002 §9.4).
- The delegations and statuses of a `did:warded` issuer are judged against
  the presented key events (RFC-0004 D9, S8; RFC-0002 §7). After a hard
  rotation declares an op key compromised, the delegations and statuses
  that key signed stop counting unless they are sealed or re-signed with a
  key that counts. A re-signed delegation keeps its payload and its
  `delegation_id`, so the chains, consents and statuses that reference it
  are unchanged (RFC-0002 §9.1). A delegation that stops counting is
  reported only when a consent's chain reaches it (C10); a status that
  stops counting is not reported itself, only the freshness it no longer
  gives (C15). The `revoked` list of a status signed by any key of the
  issuer's presented chain keeps counting, in full if the status is judged
  ok, and otherwise for the delegations signed by that same key only (§8).
- Only the declarations that the bundle or the supplied key history holds
  are applied. For a **witnessed** identity (RFC-0002 §5.10), a withheld
  declaration is bounded as a withheld status is: a grant of the identity
  counts only while its witnesses vouch for key events that the run has
  (C15.2; RFC-0004 C9b), so withholding a declaration stops helping
  `max_age` seconds after enough of them accepted it. RFC-0002 §9.3 states
  this bound and its limits: it holds for a holder that delivers its key
  events and for witnesses that follow their rules, but not for the log
  before an adoption of witnesses, nor under a fork from a state without
  witnesses. A result whose counted participants are all witnessed carries
  `"key_revocation": "fresh"`. For an identity without witnesses nothing
  bounds the withholding, and a result whose counted participants are all
  `did:warded` identities, at least one of them unwitnessed, carries
  `"unchecked"`.
- Rotation and revocation are independent. A rotation revokes no
  delegation, and a delegation signed by a superseded op key keeps
  counting until its issuer revokes it (§8) or declares that key
  compromised.

## 12. Security considerations

- **Amplification (NEG-005).** Every caveat, the delegation depth and the
  validity window are checked between every parent and child (C12), and the
  leaf is checked against the consent (C13) or the request (RFC-0007 QS). A
  delegate cannot widen what it received; any attempt makes the bundle
  INVALID.
- **Cross-kind amplification.** Authority to consent must never become
  authority over resources, nor the reverse. A delegate holding a consent
  delegation with `delegate` ≥ 1 might try to issue a child with `servers`
  and `resources`, and a delegate holding a resource delegation a child
  with `roles` and `agreement.consent`. Both fail C12 (`E_AMPLIFICATION`):
  the kind of a chain is fixed by its root (§7.8). A resource leaf fails
  C13 and a consent leaf fails request scope (both `E_SCOPE`), and a
  resource delegation cannot list an action in the `agreement` namespace
  (D1, `E_SCHEMA`), so even a root signed by mistake with both intents
  cannot be used for both. An owner that wants an agent to do both issues
  two roots, one of each kind.
- **Self-dealing.** Without §7.7, an agent that is also a party to an
  agreement could consent both for itself and for its principal, and the
  structural checks would find nothing wrong (NEG-003 in substance). The
  participant-audience rule forbids that one case: the same key acting as a
  party and as a delegate in the same agreement (`E_SCOPE`); an op key of a
  `did:warded` party acting as a delegate is noted instead (`E_PARTY_KEY`,
  C14a). It does not forbid self-dealing in general (§7.7). A delegate
  that holds delegations from several participants may consent for each
  of them in one agreement (dual agency); the result is VALID, because
  each principal's grant allowed it, and the shared `signer` is visible in
  the `authority` entries. Open grants do not exist: every root carries
  `agreements` or `counterparties` (§4.1).
  A root restricted by `agreements` only still lets the delegate choose the
  counterparties of the listed agreements, and one restricted by
  `counterparties` only lets it write any version-1 agreement without
  `resolves` with those counterparties (amendments and resolution
  agreements need an exact `agreements` caveat on the root, §7.3). Since the delegate may write the agreement, `roles` gives
  no protection here: the delegate chooses which role the principal holds.
  Principals SHOULD list in `counterparties` only keys they know, and in
  `agreements` only agreements they have read.
- **Commitments not attributed to the principal.** `commitments: "none"`
  (§7.5) checks only the `by` member of commitments. An agreement written
  by the delegate can still describe obligations of the principal in
  `title`, `intent` or another participant's commitment `text`, and the
  consent counts. Principals that need protection against such text SHOULD
  restrict `agreements` to agreements they have read.
- **Amendments and resolutions.** An amendment (RFC-0004 §10.2) can
  rewrite the principal's role and commitments in an existing agreement,
  and a resolution agreement (RFC-0004 §10.4) can waive rights the
  principal holds in conflicting agreements. Neither is a new relationship
  that `counterparties` describes. A delegated consent to either therefore
  counts only under a chain whose root, signed by the principal, has an
  `agreements` caveat listing its exact `version_id`, so that every link
  lists it (§7.3, C13): the principal must have seen the exact bytes
  before authorizing the delegate, and a delegate cannot add the version
  to a child of a broader root by re-delegating. Because the caveat is
  matched on `version_id`, a delegation issued for version 1 never covers
  a later version.
- **Instruments of a resolution.** The instruments named in a resolution
  agreement's `resolves.instruments` (RFC-0005 §10.4.3) are ordinary
  agreements: a version 1 without `resolves`, such as a replacement
  agreement, needs no exact-version scope, so a delegate holding a
  `counterparties`-only chain can consent to it for the principal, within
  those counterparties, as to any new agreement. The resolution agreement
  itself names each instrument by `version_id`, and every affected actor
  consents to it under exact-version scope, so no instrument can be
  substituted after that consent; but the content of a replacement
  agreement is bound by the ordinary M2 rules only. Principals who want
  exact-version control over every agreement SHOULD use `agreements`
  caveats on every root.
- **Confused deputy across agreements.** Without `agreements`, a delegation
  authorizes consent to any agreement with the listed counterparties in
  which the principal holds one of the listed roles (except amendments and
  resolution agreements, §7.3). Principals SHOULD also
  restrict `agreements` or the window.
- **Unbounded authority.** `check=none` links need no freshness evidence, so
  their revocation takes effect only when the revoking status is in the
  bundle (C14 applies to them like to any link; there is no `max_age` bound
  when it is withheld). They are therefore limited to a 24-hour window (step D3)
  so that every authority either expires quickly or must be refreshed by
  positive statuses.
- **Withholding and replay of statuses.** See §9: bounded by `max_age` and
  visible in `status_times`. Principals choose `max_age` as the longest
  delay they accept between revoking a link and every verifier treating it as
  not established. The bound holds only while the issuer follows §5.3: an
  issuer device that does not know of a revocation (an unsynchronized second
  device, a restored backup) and keeps signing statuses listing the link as
  active keeps it fresh indefinitely in any bundle from which the revoking
  status is withheld.
- **Equivocation by an issuer.** An issuer that signs one status listing D as
  active and another listing D as revoked has broken §5.3. Union semantics
  make the revocation win wherever both are present. A single status listing
  D in both arrays is `E_SCHEMA`.
- **Future-dated statuses.** A status whose `issued_at` is later than `at`
  is ignored for freshness at `at` (§9 condition 3). An issuer that
  future-dates a status breaks §5.3 and extends its link's apparent
  freshness for verifications at later times; this is visible in
  `status_times`.
- **Time is supplied, not read.** Verifiers do not read a clock (RFC-0004
  §8.1). A relying party making a current decision MUST pass its own current
  time as `at`; passing an older `at` to make a stale or expired link count is
  a misuse that this specification cannot prevent.
- **Bundle poisoning.** As in M1, anyone who can add an element to a bundle
  can make it INVALID (a malformed delegation or status, a duplicate, or a
  genuine revoking status). This never yields a false VALID.
- **Unsupported algorithms fail safe.** A delegation or status with an `alg`
  other than `Ed25519` is noted (`E_UNSUPPORTED_ALG`) and unusable, so the
  result is at best INDETERMINATE; an unusable status never contributes to
  revocation or freshness.
- **Signer keys.** The key that signs a delegated consent differs from that
  consent's participant (C6) and is not validated by A3 unless it happens to
  be another participant, so its key validity is checked at C6 before any
  signature operation; issuer (`did:key`) and audience keys of delegations
  are checked at D2, and the signing key of a `did:warded` issuer at D5 or
  S4. A signer that is another participant passes C6 and fails `E_SCOPE`
  at C13 (§7.7), not `E_SIGNER_MISMATCH`; a signer that is a known op key
  of a `did:warded` participant passes C6 and C13 and is noted
  `E_PARTY_KEY` at C14a.
- **Compromised issuer keys.** A thief of a `did:warded` issuer's op key
  can sign delegations and statuses that count until a compromise
  declaration is presented; until then, the statuses it signs can
  revoke every delegation of the issuer. After the declaration they
  revoke only the delegations that the stolen key signed (§8): a thief, or
  anyone holding an op key of the issuer that survives, can revoke those,
  for good, but no delegation signed by another key. This denies service
  only. A delegation of the stolen key that the issuer re-signs with a key
  that counts, instead of sealing it, is out of the thief's reach
  (RFC-0002 §10, Op key theft). The issuer seals or re-signs the genuine
  statuses of the declared key that revoke delegations signed by other
  keys, which otherwise stop revoking them (ADR-0009, confirmation 10).
  The thief cannot rotate, declare a compromise or seal from the chain
  that introduced the stolen key: K9 rejects a chain in which an op key
  is also a rotation key of an earlier state, or signs a later rotation
  as one (RFC-0002 §5.7, §10, which states the one exception, after a
  fork made by the issuer's rotation keys themselves; ADR-0009,
  confirmations 7 and 11). A revocation signed with a key that the issuer's
  presented key events do not contain revokes nothing (§8).
- **Withheld key events.** An assembler can omit the key events that
  declare an issuer's key compromised; the delegations that key signed then
  count. Withholding or adding authentic key events also changes which
  delegations a status revokes, so it can flip a result between VALID and
  INVALID `E_REVOKED`, in both directions: withholding the declaration of a
  status's key, or adding a rotation that seals that status, makes it
  revoke every delegation of its issuer instead of only those its key
  signed (§8; RFC-0002 §9.3; ADR-0009, confirmation 12). The result's
  `identities` reports the key state used, and key events that the verifier
  supplies itself cannot be withheld from it (RFC-0002 §9.3). For a
  witnessed issuer the first effect is bounded: its chains count only while
  its witnesses vouch for the key events presented (C15.2, §11.4). The
  effect on revocations is not: C15.2 never changes `RevokedSet`.
- **Denial of service.** At most 32 delegations, 32 statuses of at most 512
  ids each, chains of at most 8 links, 32 consents, 256 key events and 256
  witness checkpoints (RFC-0002 §10) bound verifier work; a delegation
  lists at most 8 servers and 64 resources, compared as strings. RFC-0007
  §5.3 gives the bounds of a request bundle.

## 13. Privacy considerations (AN-008)

- A delegation reveals its issuer, audience, the roles and actions granted,
  and every agreement version id and counterparty it lists, to anyone holding a
  bundle containing it. Principals SHOULD issue narrow delegations per use
  rather than one broad delegation reused across relationships, and SHOULD
  NOT list unrelated agreement version ids.
- A status reveals the ids it lists. Issuers SHOULD issue narrow statuses
  (listing in `active` only the delegations relevant to the relying party)
  instead of complete lists; §9 is designed so that narrow statuses are
  sufficient.
- A resource delegation reveals every server and every resource it lists;
  resource identifiers may be contact identifiers such as phone numbers
  (RFC-0007 §14). Owners SHOULD list only the resources an agent needs.
- Selective disclosure of delegations and statuses is future work.

## 14. Invariants covered

| Invariant | How M2 enforces it | Steps |
|---|---|---|
| NEG-003 no commitment without valid authority | A consent signed by another key counts only through a verified chain rooted in the participant (its own key, or for a `did:warded`, a key judged ok against the presented key events), scoped to this agreement and role; a participant cannot also be a delegate in the same agreement (`E_SCOPE`), and a delegate that is an op key of a `did:warded` participant leaves the consent not established (`E_PARTY_KEY`). Self-dealing through keys that are not parties is limited by the principal's caveats, and every root carries `agreements` or `counterparties` (§4.1, §7.7, §12) | D1, D9, C6, C10–C14, C14a |
| NEG-005 delegation cannot amplify | Subset attenuation of every caveat, strictly decreasing depth, nested windows; the kind of a chain is fixed by its root, so consent authority never becomes resource authority or the reverse | C12, C13, RFC-0007 QS |
| NEG-010 revocation freshness explicit | Positive freshness with a per-link `max_age`; `status_times` and `delegation_revocation` in the result; for identity keys, `key_revocation` (`"unsupported"`, `"unchecked"` or `"fresh"`, RFC-0002 §9.4), and, for a witnessed root issuer, freshness of its key state with a per-identity `max_age`, reported in `key_freshness` | C15, RFC-0004 C9b and §9.3 |
| Principle 3.4 revocability | Only the legitimate issuer can revoke a link; revocation is verifiable offline; revocation, staleness, expiration, withdrawal and termination are distinct | C14, C15, §11.3 |
| Principle 3.3 least authority | Caveats `agreements` (exact versions), `counterparties` (at least one on every consent root), `commitments`; `servers` and an explicit list of at most 64 `resources` on every resource delegation; 24-hour cap on links that need no freshness evidence | D1, D3, C12, C13 |
| NEG-006 no silent modification | Delegated consent to an amendment or a resolution agreement counts only under a chain whose root, signed by the principal, has an `agreements` caveat listing its exact `version_id` (hence every link lists it); a delegation for one version never covers another | C12, C13 |
| AN-007 declarations vs facts | `issued_at` and `signed_at` are declarations; `status_times` reports them as such | §9, §11.2 |
| AN-008 privacy (guidance) | Narrow delegations and statuses | §13 |

## 15. Version history

- `warded/0.8` (M6, ADR-0011, ADR-0012 and ADR-0013): the objects of this
  document change only in their `spec` value. Delegations and statuses made
  under `warded/0.7` are re-issued under `warded/0.8`, never re-minted:
  continuity covers agreement objects only (RFC-0004 §4.1). §7.3 states
  that a carry-forward, being an amendment, needs a root caveat naming its
  exact `version_id`. New step C15.2: a chain whose root issuer is a
  witnessed `did:warded` identity counts only while its key state is fresh
  (notes `E_KEY_STATE_STALE` and `E_KEY_STATE_CONFLICT`, RFC-0002 §7.6);
  the freshness of statuses, formerly C15.2, is now C15.3, and the counted
  outcome C15.4. VerifyChain takes the usable witness checkpoints (§10.1).
  Revocation (§8) is unchanged. A verifier may supply key history beside
  the bundle (RFC-0002 §6.6): it changes no step here, and counts wherever
  this document reads key events, and C10 may note
  `E_KEY_SNAPSHOT_CONFLICT`. For a bundle without a witnessed identity,
  every outcome is unchanged apart from `spec`.
- `warded/0.7` (M5, ADR-0010): a delegation is a **resource delegation**
  if it has the new members `servers` (1–8 actor identifiers, syntax only)
  and `resources` (1–64 opaque resource identifiers), which go together,
  and a **consent delegation** otherwise (§4.1). A resource delegation has
  no `roles`, no `commitments` and no action in the `agreement` namespace,
  and has `counterparties` (exactly one) if and only if it has
  `agreements`; `roles` stays required on consent delegations, and the root
  rule applies to consent roots only (§4.1). New §7.8; C12 gains a kind
  clause (P has `servers` if and only if C has) and subset clauses for
  `servers` and `resources`, and its `roles` clause applies when P has
  `roles`; C13 gains the clause "the leaf has no `servers`". RFC-0007
  reuses C10, C12, C14 and C15 for requests (§10.1). A status may revoke
  delegations of both kinds (§5.1, §8). For a bundle without resource
  delegations, every outcome is unchanged apart from `spec`; a resource
  delegation in an RFC-0004 bundle passes D1–D9 like any delegation and
  never makes a consent count (C13).
- `warded/0.6` (M2b, ADR-0009): a delegation `issuer`, a status `issuer`
  and `counterparties` entries may be `did:warded` identities (RFC-0002);
  `audience` and `signature.key` remain `did:key`. The signing key of a
  `did:warded` issuer is checked by RFC-0004 steps D5 and S4 and judged
  against the bundle's key events at D9 and S8; a delegation unusable at
  D9 is noted at C10 only when a chain reaches it, and a status unusable
  at S8 is noted only when its key is outside its issuer's presented
  chain, whose `revoked` list otherwise still counts for the delegations
  that the same key signed (§8, §10.1); new step
  C14a notes `E_PARTY_KEY` when a link audience is an op key of a
  `did:warded` participant, C13 being unchanged (§7.7); §11.3 gains
  declared key compromise and §11.4 is rewritten. For a bundle whose
  actors are all `did:key`, every outcome is unchanged apart from `spec`.
- `warded/0.5` (M4, ADR-0008 decision D2): the `agreements` caveat is
  matched against the agreement's `version_id` instead of its
  `agreement_id` (§7.3); a delegated consent to an agreement with `base` or
  `resolves` requires an `agreements` caveat on the root, hence on every
  link, listing its `version_id` (§7.3, C13); VerifyChain's
  `context` carries `version_id` and those two facts instead of
  `agreement_id` (§10.1). The objects of this document change only in their
  `spec` value. For a version 1 agreement without `resolves` every outcome
  is unchanged.
- `warded/0.4` (M3): `spec` value only.
- `warded/0.3` (M2 as amended, ADR-0005): root caveat rule (§4.1).
- `warded/0.2` (M2): first version of this document.

RFC-0004 §14 lists the changes of each version in full.
