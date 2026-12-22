# RFC-0007 — Resource Requests (M5)

| | |
|---|---|
| Status | Draft (normative for milestones M5, M6 and M2b.1) |
| Protocol version | `warded/0.8` (pre-release; see §16 for changes from `warded/0.7`, the first version of this document) |
| License | CC-BY-4.0 (see `spec/LICENSE`) |
| Related | RFC-0003 (delegation, revocation, resource delegations, steps C10–C15), RFC-0004 (bundles, steps K1–K9, CP1–CP7, D1–D9 and S1–S8, the agreement verification run at step QA), RFC-0002 (identity, key events, witness checkpoints, key snapshots), RFC-0006 (canonical JSON, time arithmetic, signatures, domain tags), ADR-0006 (as amended), ADR-0010 (M5 decisions, the warded-mcp profile), ADR-0011 (agreement continuity), ADR-0012 (witness checkpoints), ADR-0013 (key snapshots and supplied key history), `testvectors/README.md` |

Key words as in RFC 2119 / RFC 8174.

## 1. Scope

The system that controls a resource decides who may use it (handoff §5.1,
§10). This document gives such a system, a **resource server**, a way to
check, before it acts, from signed bytes alone and with no network, that an
agent asking it for one operation holds authority delegated by the
resource's owner, that this authority covers exactly this operation, this
resource and this server, and that it is not revoked by any status the
server holds, is fresh and has not expired (§12.2).

The authority is a **resource delegation**: an RFC-0003 delegation with the
members `servers` and `resources` (RFC-0003 §4.1, §7.8). It is issued,
attenuated, revoked and kept fresh exactly like a consent delegation, by
the same objects and the same steps; one revocation status can revoke
delegations of both kinds. This document adds what a resource server needs
to use it:

- the **request**: one operation asked by one agent of one server, signed
  by the agent (§4);
- the **request bundle**: the request with the evidence that supports it
  (§5);
- their identifiers and domain tags (§6);
- **VerifyRequest**, the validation algorithm (§8), its result (§9) and
  its error codes (§10);
- the obligations of a server that relies on it, and of any other relying
  party (§11);
- what a VALID result means and does not mean (§12).

Since `warded/0.8`, a server may also supply key history that it holds,
beside the request bundle: key event logs, which prove themselves, and key
snapshots, for which the server vouches (§8.1, RFC-0002 §5.12, §6.6).

Out of scope:

- what an action or a resource identifier means: each server defines its
  own in a **server profile**, which is not part of this specification
  (§7);
- access control beyond the delegation. A server keeps its own policy,
  limits and human confirmations; a VALID result is necessary, never
  sufficient (§11.2, ADR-0006);
- detecting that a request was already executed: a verifier holds no
  state, and single use is an obligation of the server (§11.4, §12.3);
- prospective revocation, durable evidence of past operations and signed
  receipts (evidence work, EPIC 5; §12.4);
- policy languages, wildcards, prefixes, counters and content limits in
  delegations: only exact-match caveats exist (ADR-0010);
- external capability formats such as UCAN or Biscuit, which Warded does
  not accept (ADR-0010);
- transport: how a request reaches a server (for example a member of an
  MCP `_meta` object) is defined by the server profile;
- delegated negotiation events (M3.1) and a standalone result for consent
  authority (ADR-0005).

A clean-room verifier needs this document, RFC-0003 (delegations, statuses,
steps C10–C15), RFC-0004 (steps K1–K9, CP1–CP7, D1–D9, S1–S8 and the
algorithm run at QA), RFC-0002 (key events, KeyState, witness checkpoints,
KeyFresh, supplied key history) and RFC-0006.

## 2. Concepts

- **Resource server** (or server): the actor that controls a resource and
  executes operations on it, named by an actor identifier (RFC-0002 §3.3).
  It assembles request bundles, runs VerifyRequest and decides (§11).
- **Owner**: the issuer of the root of the chain behind a request,
  `chain[0].issuer`, a `did:key` or a `did:warded`. VerifyRequest reports
  it; whether this actor controls the resource is the server's decision
  (§11.2). Anyone can issue a root: a VALID result names the owner whose
  authority it establishes, and says nothing about any particular resource
  until that owner is compared with the one the relying party recognizes
  (§11.9).
- **Agent**: the issuer of a request, which is the audience of the leaf of
  its chain; always a `did:key` (RFC-0003 §4.1).
- **Resource delegation**, **consent delegation**: a delegation with the
  member `servers` is a resource delegation; one without it is a consent
  delegation (RFC-0003 §4.1). Every link of a chain has the kind of its
  root (RFC-0003 §7.8). Only a resource delegation authorizes a request
  (QS), and only a consent delegation authorizes a consent (RFC-0003 C13).
- **Action**: an opaque string naming an operation (RFC-0003 §7.1), defined
  by the server profile.
- **Resource identifier**: an opaque string `scheme:value` (§4.1), defined
  by the server profile and compared byte for byte.
- **Arguments object**: a JSON object, defined by the server profile, that
  describes the arguments of an operation that the profile binds (a
  profile may leave some parameters unbound, §7). A request carries its
  digest (§6). It is data, not a protocol object (§3).
- **Request**: a statement signed by an agent asking one server to perform
  one action, on one resource or on the set of resources it was granted,
  with one arguments object, under one leaf delegation, within a lifetime
  of at most 300 seconds (§4).
- **Request bundle**: the request, the optional arguments object, the
  delegations, revocation statuses, key events and witness checkpoints
  that support it, and, when the authority is bound to an agreement, the
  RFC-0004 bundle of that agreement (§5).
- **Supplied key history**: key event logs, and key snapshots that
  summarize the key events of one identity each, that the server holds and
  gives to VerifyRequest beside the request bundle (§8.1, RFC-0002 §6.6).
  It is never read from a bundle.
- **Agreement binding**: a resource delegation that carries `agreements`
  and `counterparties` authorizes requests only while one of the listed
  agreement versions, with the owner and the counterparty among its
  participants, is VALID and within its validity period (step QA).

## 3. General rules

The general rules of RFC-0004 §3 and RFC-0003 §3 apply to every protocol
object of this document, the request and the request bundle:
`warded-json-v1` input, closed objects (a member not listed for that
object in §4 or §5 is `E_SCHEMA`), pattern semantics of RFC-0006 §4.0, no
`null` values, byte lengths after escape decoding, "unique" meaning no two
equal elements, the formats `b64url`, `hashref` and `timestamp` of
RFC-0006 §4.1, actor identifiers with their syntax rules and key validity
rules (RFC-0002 §3.3), byte-order comparison of timestamps, and the
integer time arithmetic `secs()` of RFC-0006 §4.2. The objects they carry
follow their own documents (RFC-0002, RFC-0003, RFC-0004).

The arguments object (the bundle member `args`, §5.1) is not a protocol
object: of the rules above, only `warded-json-v1` input applies to it;
closed objects, no `null` values, uniqueness and patterns do not apply
inside it. Any object that passes P1 is accepted as an arguments object,
including one that contains `null` values, empty objects or arrays with
repeated elements; it is only canonicalized and hashed, at Q5.

A `warded/0.8` verifier supports exactly the `spec` value `"warded/0.8"`
for the request bundle, the request, every delegation and status, and the
embedded RFC-0004 bundle and every object in it, except the lineage
elements of the embedded bundle, which carry a value of the RFC-0004
continuity set (RFC-0004 §4.1). Key events, witness checkpoints and key
snapshots carry no `spec` member (RFC-0002 §5.8). Requests, delegations and
statuses made under `warded/0.7` are re-issued under `warded/0.8`, never
re-minted (ADR-0011).

## 4. Request

### 4.1 Payload

```json
{
  "type": "warded.request",
  "spec": "warded/0.8",
  "issuer": "did:key:z6Mk...agent",
  "server": "did:key:z6Mk...server",
  "action": "msg.send",
  "resource": "wa:12025550123@s.whatsapp.net",
  "args": "sha256:…",
  "authority": "sha256:…",
  "agreement": "sha256:…",
  "nonce": "8Q7c2Zr1Hn0J4kVbXy3a9w",
  "issued_at": "2026-12-10T09:02:00Z",
  "expires_at": "2026-12-10T09:07:00Z"
}
```

(The resource identifier is written as in the warded-mcp profile, ADR-0010;
the verifier gives it no meaning.)

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.request"` |
| `spec` | yes | exactly `"warded/0.8"` |
| `issuer` | yes | a `did:key` (RFC-0002 §2.1). A `did:warded` is `E_SCHEMA`. The agent. |
| `server` | yes | actor identifier, either form, checked for syntax only (§3). The server asked to act. |
| `action` | yes | a string matching the action pattern of RFC-0003 §4.1, whose first segment (the part before the first `.`, or the whole string if it has none) is not `agreement` |
| `resource` | no | a resource identifier: a string matching `^[a-z][a-z0-9-]{0,15}:[!-~]{1,256}$`. Absent: the request concerns the set of resources the leaf grants (§4.3). |
| `args` | no | `hashref`: the digest of the arguments object (§6) |
| `authority` | yes | `hashref`: the `delegation_id` of the leaf of the chain (RFC-0003 §6) |
| `agreement` | no | `hashref`: the `version_id` of the agreement the authority is bound to (§8.7) |
| `nonce` | yes | `b64url` decoding to 16–64 bytes. Chosen at random (≥ 128 bits of entropy) by the agent for each request. |
| `issued_at` | yes | `timestamp`. A **declaration** by the agent (AN-007). |
| `expires_at` | yes | `timestamp`, with `1 <= secs(expires_at) - secs(issued_at) <= 300` |

Schema notes (all checked at Q1, all `E_SCHEMA`):

- The lifetime `secs(expires_at) - secs(issued_at)` is an integer from 1
  to 300 seconds; 0, a negative value or more than 300 is `E_SCHEMA`. The
  bound and the 60-second allowance of step QT are constants of
  `warded/0.8` (§8.1).
- A resource identifier is a scheme of 1 to 16 characters (a lowercase
  ASCII letter, then lowercase letters, digits or hyphens), a colon, and 1
  to 256 printable ASCII characters other than space (which may include
  further colons). Two identifiers match only if they are equal as
  strings: no case folding, normalization, prefix, wildcard or hierarchy
  exists in any `warded/0.x` verifier.
- The `agreement` namespace of actions is reserved for consent authority
  (RFC-0003 §7.1): `"agreement"`, `"agreement.consent"` and any other
  action beginning with `"agreement."` are `E_SCHEMA` in a request.
- A request has no `signed_at`: `issued_at` is its declared signing time.

### 4.2 Signed envelope

```json
{
  "payload": { …request payload… },
  "signature": { "alg": "Ed25519", "key": "did:key:z6Mk...agent", "value": "<86 b64url characters>" }
}
```

The envelope has exactly the members `payload` and `signature`; `signature`
has exactly `alg`, `key` and `value`, with the rules of RFC-0003 §4.2:
`alg` matches `^[A-Za-z0-9-]{1,32}$`, `key` is a `did:key` (rules 1–4; a
`did:warded` is `E_SCHEMA`), `value` matches `^[A-Za-z0-9_-]{1,128}$`.

The signature is computed over `M("warded/v1/request", payload)` (RFC-0006
§6.2) by the agent: `signature.key` MUST equal `payload.issuer` (Q2).

### 4.3 Meaning of the members

- `server` names the one server that may act on the request. A request
  naming a server that the leaf does not list is out of scope (QS); a
  server checks that it is itself the server named (§11.2).
- `action` is compared by exact string with the leaf's `actions` (QS).
- `resource`, when present, is the one resource the operation concerns,
  and must be listed in the leaf's `resources` (QS). When absent, the
  operation concerns the set of resources the leaf grants, which the
  result reports in `resources`; the server MUST then restrict the
  operation and what it returns to that set (§11.6). Which actions may be
  requested without a resource is a matter for the server profile (§7,
  §11.2).
- `args` binds the request to one exact arguments object. When the bundle
  discloses that object, Q5 checks its digest; otherwise the result says
  `"undisclosed"`, and the server, which knows the arguments of the
  operation it is about to execute, checks the digest itself (§11.3).
- `authority` names the leaf of the chain, from which the chain is
  resolved (C10).
- `agreement` is present if and only if the leaf carries `agreements`
  (QS), and names the bound agreement version (QA).
- `nonce`, `issued_at` and `expires_at` make each request distinct and
  short-lived. Single use is enforced by the server (§11.4).

A request always goes through a delegation: the agent is the audience of
a leaf, and a delegation never has its issuer as audience (RFC-0003 §4.1).
An owner that wants to send requests itself delegates to a key it holds.

## 5. Request bundle

### 5.1 Object

```json
{
  "type": "warded.request-bundle",
  "spec": "warded/0.8",
  "request": { …signed request envelope… },
  "args": { …arguments object… },
  "delegations": [ …signed delegation envelopes (RFC-0003 §4)… ],
  "revocations": [ …signed revocation status envelopes (RFC-0003 §5)… ],
  "key_events": [ …signed key event envelopes (RFC-0002 §5)… ],
  "witness_checkpoints": [ …signed witness checkpoint envelopes (RFC-0002 §5.11)… ],
  "agreement": { …RFC-0004 bundle… }
}
```

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.request-bundle"` |
| `spec` | yes | string; see step QB1 |
| `request` | yes | object: a request envelope (validated in steps Q1–Q4) |
| `args` | no | object: the arguments object whose digest the request names (Q5). Not a protocol object (§3): any members and values, `null` included, bounded only by P1. |
| `delegations` | yes | array of 0–8 values (each validated in steps D1–D9) |
| `revocations` | no | array of 0–32 values (each validated in steps S1–S8). Absent is equivalent to `[]`. |
| `key_events` | no | array of 0–256 values: key events of any `did:warded` identities, in any order (each validated in steps K1–K9, RFC-0002 §6). Absent is equivalent to `[]`. |
| `witness_checkpoints` | no | array of 0–256 values: witness checkpoints of any `did:warded` identities, in any order (each validated in steps CP1–CP7, RFC-0002 §6.5). Absent is equivalent to `[]`. |
| `agreement` | no | object: an RFC-0004 bundle (RFC-0004 §7), verified as a whole by RFC-0004 at step QA only |

A request bundle is a transport container: it is not signed and has no
identifier. The order of elements in `delegations`, `revocations`,
`key_events` and `witness_checkpoints` affects only which error or note is
reported first.

The `key_events` of a request bundle are used for its own delegations and
statuses (D9, S8), and its `witness_checkpoints` for the key-state
freshness of its own chain (QT). Neither ever applies to the embedded
`agreement` bundle, which carries its own (RFC-0004 §7), exactly as the key
events of a negotiation bundle never apply to its embedded bundles
(RFC-0005 §7.1). An owner's key events needed by both are included in both,
or supplied once as key history (§8.1), which reaches both. Checkpoints are
never part of a key history: those needed by both are included in both.

A chain has at most 8 links (RFC-0003 §2), so `delegations` holds at most
8 elements. It may be empty: VerifyRequest then notes
`E_AUTHORITY_MISSING` (C10), because a missing delegation is not a defect
of the bytes that are present.

### 5.2 Assembly

Bundle assembly is outside the validation algorithm, but a server that
relies on VerifyRequest assembles its bundles as §11.1 requires: from its
own store, never from material supplied with the request other than the
request envelope and, if its profile uses one, what it needs to rebuild the
arguments object. Assemblers follow RFC-0004 §7: they deduplicate statuses
by `status_id`, key events by `event_id` and witness checkpoints by
`checkpoint_id`, make available for every `did:warded` issuer of the chain
its key events from its inception to the latest one they know, closed under
`prev`, in the bundle or as supplied key history (§8.1), include, if that
latest one designates witnesses, the newest checkpoint they hold from each
of them (RFC-0002 §5.9), and keep only copies whose keys count. As in
RFC-0004, one defective or extra element makes the whole bundle INVALID
(bundle poisoning, §13).

### 5.3 Nesting depth and size

The schemas of this document, RFC-0002, RFC-0003 and RFC-0004 are closed.
In a schema-conforming request bundle, `key_events` reach depth 6 (bundle
→ `key_events` → envelope → `payload` → `next` → `digests`, or
`witnesses` → `keys`), `delegations` and `revocations` depth 5 (bundle →
`delegations` → envelope → `payload` → `validity`, `actions`, `servers`,
`resources` or another inner array or object), `witness_checkpoints` depth
4 (bundle → `witness_checkpoints` → envelope → `payload`), and `request`
depth 3. A schema-conforming RFC-0004 bundle has depth at most 6 (RFC-0004
§13), so the `agreement` member reaches depth 7.

`args`, a key event of a reserved type (RFC-0002 §6.1, noted and never
used), and an `agreement` that does not conform (for example a bundle
with another `spec`, which RFC-0004 halts at B1 without inspecting its
other members) are bounded only by P1: an `args` or `agreement` member
whose own depth exceeds 31 makes the request bundle INVALID (`E_DEPTH`,
P1), even if the embedded bundle, verified alone, would be INDETERMINATE.
The embedded bundle, re-serialized alone at QA, is verified with the same
limits as a standalone bundle, and its depth and length cannot exceed what
they were inside the request bundle.

The whole request bundle is at most 1 MiB (P1). Verifier work is bounded:
in the request bundle, 1 request, at most 8 delegations, 32 statuses, 256
key events of at most 9 signatures each and 256 witness checkpoints; in the
embedded bundle, the bounds of RFC-0004 §13. That is at most 5257 signature
verifications in all (1 + 8 + 32 + 2304 + 256 in the request bundle, 32 +
32 + 32 + 2304 + 256 in the embedded bundle), and at most 74 478
`nextdigest` computations for key events, twice the bound of RFC-0004 §13.
A supplied key history (§8.1), whose documents each have the limits of P1
(RFC-0006 §2), adds at most 6912 signature verifications and 1 094 784
`nextdigest` computations, once per call, and raises the `nextdigest` bound
of the two runs together to 3 181 568, of which the rotations of the two
bundles cost at most 992 000 (RFC-0002 §6.4).

## 6. Identifiers and tags

```
request_id  = hashref("warded/v1/request-id",   payload)        (RFC-0006 §5)
args digest = hashref("warded/v1/request-args", arguments object)
```

`payload` is the request envelope's `payload`, and the arguments object is
the object whose digest the request carries; each is canonicalized with
`warded-jcs-v1`. The signature is not part of `request_id`: two envelopes
with the same payload are the same request, whatever their signatures.
`request_id` commits to every member of the payload, the agent, the
server, the action, the resource, the arguments digest, the leaf, the
bound agreement, the nonce and both times included; a server uses it to
enforce single use (§11.4). An arguments object is a `warded-json-v1`
object (RFC-0006 §2): an agent that computes its digest uses only values
that profile accepts, for example safe integers.

| Tag | Kind | Used for |
|---|---|---|
| `warded/v1/request-id` | hash (RFC-0006 §5) | `request_id` |
| `warded/v1/request-args` | hash (RFC-0006 §5) | the arguments digest `args` |
| `warded/v1/request` | signature (RFC-0006 §6.2) | request signatures |

The `v1` in these tags names the construction, not the protocol version.

## 7. Actions, resources and server profiles

Actions (RFC-0003 §7.1) and resource identifiers (§4.1) are opaque. A
verifier compares them as strings and gives them no other meaning. A
**server profile** is the document in which a server defines them; it is
not part of this specification, and nothing in it changes a result of
VerifyRequest. A profile SHOULD define at least:

- each action, and the operations it covers;
- the resource schemes it uses, how each resource is written, which form a
  grant lists when one resource has several identifiers (aliases are
  separate identifiers and are listed separately), and which actions
  require a `resource`;
- the arguments object of each operation, with a random salt when an
  argument has low entropy (§14), and the parameters of the operation that
  it leaves unbound (for example paging fields or a private search query):
  neither the request nor a record binds those (§12.2);
- how requests reach the server;
- its relying-party checks (§11.2), including which owner it recognizes
  for which resources.

The `agreement` namespace of actions is reserved for consent authority
(RFC-0003 §7.1). Two servers may give the same action or resource string
different meanings: the `servers` caveat keeps a delegation to the servers
it names (§13, confused deputy).

Example (informative): the warded-mcp profile (ADR-0010) defines the
actions `msg.read` (listing chats, reading and searching messages) and
`msg.send` (sending a message), resources `wa:<normalized JID>` with the
phone-number and LID forms of one contact listed separately, and
arguments objects such as `{"salt": …, "text": …}` for a send, so that
message text never enters a request or a record.

## 8. Validation algorithm (VerifyRequest)

### 8.1 Inputs and outputs

Inputs:

- the request bundle, as raw bytes;
- a verification time `at`, a string;
- optionally, a **supplied key history** (RFC-0002 §6.6): key event logs
  and key snapshots that the server holds, each as raw bytes. An absent
  history is an empty one.

Before P1 the verifier MUST check that `at` is a valid `timestamp`
(RFC-0006 §4.1), then that the supplied key history passes steps H1–H6 of
RFC-0002 §6.6. If either check fails, the verifier MUST NOT run the
algorithm and MUST NOT produce a result object; it reports a usage error to
its caller. These checks do not depend on the bundle, and run once per
call: the same history then serves the steps on the request bundle and the
embedded agreement run (QA). A verifier MUST NOT read a clock, a network or
any state other than these inputs: identical inputs MUST produce identical
results. In particular, VerifyRequest cannot know whether a request was
already executed (§12.3).

The algorithm maintains the state of RFC-0004 §8.1 that its steps use
(`invalid`, `indeterminate`, the key state derived by K1–K9 from the
presented key events and the supplied key snapshots, the usable witness
checkpoints, `judged` and `basis_entries`, the flags and recorded codes of
each delegation and status, and `RevokedSet`), and in addition
`request_id`, the arguments state (`"verified"`, `"undisclosed"` or
`"none"`), the `chain`, whether the chain was **resolved** (C10 returned a
chain) and **counted** (C15 returned an authority entry), and the result of
the embedded agreement run.

The steps run in this order: P1, QB1–QB2, Q1–Q5, K1–K9, CP1–CP7 for each
witness checkpoint, D1–D9 for each delegation, S1–S8 for each status,
construction of `RevokedSet`, C10, C11, C12, QS, C14, QA, QT. "**Fail
X**", "**Note X**" and "**Halt X**" have the meaning of RFC-0004 §8.1.

Only QT reads `at` directly (QT.2 includes the key-state freshness of a
witnessed owner), and QA only through the embedded RFC-0004 run, in which
only C9b, C15 and R4 read it; none of them ever fails. Every step that can
fail reads only the bundle bytes and the supplied key history. Therefore
whether the verdict is INVALID, and which INVALID code is reported, depend
only on the bundle bytes and the supplied key history (§9.1). The result
member `key_freshness` (§9.2) also depends on `at`, through KeyFresh
(RFC-0002 §7.6), and changes no verdict. The two time constants, the
300-second maximum lifetime (Q1) and the 60-second allowance (QT.1), are
fixed by `warded/0.8`, so a result never depends on a setting of the
server. Changing them requires a new `spec` value. The maximum age of a
checkpoint is chosen by the owner in its key events, as `max_age` is chosen
by the issuer of a link. A server may be stricter as a relying party
(§11.2); that never changes a result of VerifyRequest.

### 8.2 Parsing

- **P1.** Apply the `warded-json-v1` checks (RFC-0006 §2.1). On failure,
  fail with the reported code (`E_SIZE`, `E_UTF8`, `E_JSON`, `E_STRING`,
  `E_NUMBER`, `E_DUPLICATE_KEY` or `E_DEPTH`).

### 8.3 Bundle

- **QB1.** The value is an object with a member `spec` whose value is a
  string; otherwise fail `E_SCHEMA`. If `spec` is not `"warded/0.8"`, halt
  `E_UNSUPPORTED_SPEC`.
- **QB2.** The bundle satisfies §5.1: exactly the listed members, with
  every required member present; `type` is `"warded.request-bundle"`;
  `request` is an object; `args`, if present, is an object; `delegations`
  is an array of at most 8 elements; `revocations`, if present, is an
  array of at most 32 elements; `key_events`, if present, is an array of
  at most 256 elements; `witness_checkpoints`, if present, is an array of
  at most 256 elements; `agreement`, if present, is an object. Otherwise
  fail `E_SCHEMA`. The elements themselves are checked in Q1, K1, CP1, D1
  and S1, and the `agreement` object only at QA.

### 8.4 Request

With `q` the value of `request` and `p` its `payload`:

- **Q1. Schema.** `q` satisfies §4.2 (envelope, with `signature.key` a
  `did:key` satisfying RFC-0002 §3.1 rules 1–4) and `p` satisfies §4.1,
  all of: `type` is `"warded.request"` and `spec` is `"warded/0.8"`;
  `issuer` is a `did:key` satisfying RFC-0002 §3.1 rules 1–4; `server`
  satisfies the syntax rules of RFC-0002 §3.3 (either form); `action`
  matches the action pattern of RFC-0003 §4.1 and its first segment is not
  `agreement`; `resource`, if present, matches the resource pattern;
  `args`, if present, is a `hashref`; `authority` is a `hashref`;
  `agreement`, if present, is a `hashref`; `nonce` decodes to 16–64 bytes;
  `issued_at` and `expires_at` are timestamps with `1 <=
  secs(expires_at) - secs(issued_at) <= 300`; no other member. Otherwise
  fail `E_SCHEMA`. Then compute `request_id = hashref("warded/v1/request-id",
  p)` (§6).
- **Q2. Signer.** `p.issuer` satisfies RFC-0002 §3.1 rules 5–6; otherwise
  fail `E_KEY`. `signature.key` equals `p.issuer`; otherwise fail
  `E_SIGNER_MISMATCH`.
- **Q3. Algorithm.** If `signature.alg` is not `"Ed25519"`, note
  `E_UNSUPPORTED_ALG` and skip Q4: the request is unverified, so the
  result cannot be VALID. The other steps run.
- **Q4. Signature.** `signature.value` passes RFC-0006 §6.4 steps 1–4;
  otherwise fail `E_SIGNATURE_ENCODING`. The signature verifies (RFC-0006
  §6.4 step 5) under the key `p.issuer` over `M("warded/v1/request", p)`;
  otherwise fail `E_SIGNATURE`.
- **Q5. Disclosures.** In this order:
  1. If the bundle has `args` and `p` has no `args`, or the bundle has
     `agreement` and `p` has no `agreement`, fail `E_SCHEMA`: an arguments
     object or an embedded agreement that the request does not name is
     never checked, and is refused rather than carried along unseen.
  2. If the bundle has `args` and `hashref("warded/v1/request-args",
     bundle.args)` differs from `p.args`, fail `E_REQUEST_ARGS`.
  3. The arguments state is `"verified"` if the bundle has `args`,
     `"undisclosed"` if only `p` has `args`, and `"none"` if neither has.

### 8.5 Key events, witness checkpoints, delegations and statuses

- **K1–K9.** As RFC-0004 §8.4: steps K1–K9 of RFC-0002 §6 on the presented
  key events, which are the elements of `key_events` (`[]` if absent), then
  those of the supplied key history (§8.1), with the same codes, pending
  notes, conflicts and derived state.
- **CP1–CP7.** As RFC-0004 §8.4a: steps CP1–CP7 of RFC-0002 §6.5 on
  `witness_checkpoints` (`[]` if absent), for each element in array order,
  with the same codes. No CP step reads `at`.
- **D1–D9.** As RFC-0004 §8.5, for each element of `delegations`, in array
  order, whether or not the chain uses it: the schema of RFC-0003 §4.1,
  both kinds and the kind rules included (D1), then D2–D9.
- **S1–S8.** As RFC-0004 §8.6, for each element of `revocations`, in array
  order. Then build `RevokedSet` (RFC-0003 §8).

These are the steps of RFC-0004, with the same codes: a checkpoint,
delegation or status that RFC-0004 accepts is accepted here, and the
reverse. A consent delegation passes D1 in a request bundle as in any
bundle; it never authorizes a request (QS).

### 8.6 Chain and scope

- **C10. Resolve.** As RFC-0003 §10.2 step C10, with `id = p.authority`: a
  missing link → note `E_AUTHORITY_MISSING`; a link unusable at D9 → note
  the key-state code recorded there; a link unusable at D6 → no new note
  (`E_UNSUPPORTED_ALG` was noted at D6); an 8th link that still has a
  `parent` → fail `E_AUTHORITY_CHAIN`. If C10 returns a note, or reaches a
  link unusable at D6, the chain is not resolved: steps C11 to QT are
  skipped, and the run goes to the result (§8.9). Otherwise the chain is
  **resolved**: `chain[0] … chain[n-1]` as in RFC-0003 §10.2, with `leaf =
  chain[n-1]` and `owner = chain[0].issuer`.
- **C11. Shape.** If any of the following is false, fail
  `E_AUTHORITY_CHAIN`:
  - for every i in 1 … n-1: `chain[i].issuer == chain[i-1].audience`;
  - `leaf.audience == p.issuer`.

  This is RFC-0003 C11 without its participant clause: the root may be
  issued by any actor, reported as `owner`, and the server decides whether
  that actor controls the resource (§11.2).
- **C12. Attenuation.** As RFC-0003 §10.2 step C12, the clauses on
  kinds, `servers` and `resources` included (RFC-0003 §7.8):
  fail `E_AMPLIFICATION`.
- **QS. Scope.** If any of the following is false, fail `E_SCOPE`:
  - `leaf` has `servers`: a consent delegation never authorizes a request
    (after C12, every link of the chain is then a resource delegation);
  - `p.server ∈ leaf.servers`;
  - `p.action ∈ leaf.actions`;
  - if `p` has `resource`: `p.resource ∈ leaf.resources`;
  - `leaf` has `agreements` if and only if `p` has `agreement`, and if
    both do, `p.agreement ∈ leaf.agreements`.

  QS is a group with a single code: the order of its checks does not
  change the outcome.
- **C14. Revocation.** If, for any i in 0 … n-1, `(chain[i].issuer,
  delegation_id(chain[i])) ∈ RevokedSet`, fail `E_REVOKED` (RFC-0003 §8).

RFC-0003 steps C13 and C14a do not apply to requests: there is no consent
and no participant. Since C10 to C14 depend only on the bundle bytes and
the supplied key history (RFC-0003 §10.4), so do `E_AUTHORITY_CHAIN`,
`E_AMPLIFICATION`, `E_SCOPE` and `E_REVOKED`.

### 8.7 Agreement binding

- **QA.** Runs only if `leaf` has `agreements`. Then `p` has `agreement`
  (QS), and `leaf` has exactly one counterparty (RFC-0003 §4.1). In order:
  1. If the bundle has no `agreement`: note `E_AGREEMENT_UNCONFIRMED`, and
     QA ends.
  2. Let `r` be the RFC-0004 result object of
     `Verify(JCS(bundle.agreement), at, history)`: the RFC-0004 §8
     algorithm run on the canonical bytes of the embedded bundle (RFC-0006
     §3) at the same `at` and with the same supplied key history (§8.1), as
     RFC-0005 step O4 does. The run is independent: its notes and failures
     are not those of this run, and the key events and witness checkpoints
     of the request bundle take no part in it.
  3. If `r.verdict` is INVALID: fail `E_AGREEMENT`.
  4. If `r.version_id` is `null` (the run halted at RFC-0004 B1): note
     `E_AGREEMENT_UNCONFIRMED`, and QA ends.
  5. With `actors` the `participants[].actor` values of the embedded
     agreement (`bundle.agreement.agreement`, which passed RFC-0004 A1–A5,
     with A1 in current mode, since `r` is neither INVALID nor halted at
     B1): if `r.version_id`
     differs from `p.agreement`, or `owner` is not in `actors`, or
     `leaf.counterparties[0]` is not in `actors`, fail `E_AGREEMENT`.
  6. If `r.verdict` is INDETERMINATE, or `r.window` is not
     `"WITHIN_VALIDITY"`: note `E_AGREEMENT_UNCONFIRMED`.

The order matters: every condition that fails (3, 5) depends only on the
bytes and the supplied key history (RFC-0004 §9.1), and is decided before
any condition that depends on `at` (6), so `E_AGREEMENT` never depends on
`at`. A supplied rotation that a key event of the embedded bundle does not
authorize makes `r` INVALID as if the bundle held it (RFC-0002 §5.12, E1),
even when it resolves in no other run of the call. A witnessed participant
of the embedded agreement whose key state is not fresh at `at` leaves `r`
INDETERMINATE (RFC-0004 C9b, C15), and the binding unconfirmed (6), even
when the request bundle itself holds fresh checkpoints of that identity.
The comparisons are string comparisons (RFC-0002 §4): a `did:warded` owner
or counterparty matches only the same `did:warded` participant.

`JCS(bundle.agreement)` yields the same parsed value as the embedded
object, so `r` is exactly the result of verifying the embedded bundle
alone, with the same `at` and the same supplied key history.
Implementations MAY run RFC-0004 on the original substring or on the parsed
value instead, provided the result is identical.

### 8.8 Time

- **QT.** The only step that reads `at` directly. It runs when the chain
  was resolved and C11 to QA did not fail. Both parts run, and each notes
  at most one code:
  1. **Request lifetime.** If `secs(p.issued_at) > secs(at) + 60`, note
     `E_REQUEST_NOT_YET_VALID`. Otherwise, if `secs(at) >=
     secs(p.expires_at)`, note `E_REQUEST_EXPIRED`.
  2. **Chain.** Run RFC-0003 §10.2 step C15 on the chain, with the usable
     checkpoints of this bundle: the leaf not yet valid → note
     `E_AUTHORITY_NOT_YET_VALID`; otherwise the leaf expired → note
     `E_AUTHORITY_EXPIRED`; otherwise `owner` a witnessed `did:warded`
     whose key state is stale or in conflict at `at` (KeyFresh, RFC-0002
     §7.6) → note `E_KEY_STATE_STALE` or `E_KEY_STATE_CONFLICT`; otherwise
     a `check=status` link not fresh at `at` (RFC-0003 §9) → note
     `E_REVOCATION_STALE`; otherwise the chain is **counted**, with the
     authority entry of RFC-0003 §10.3 (`chain` and `status_times`).

A request is therefore within its lifetime at `at` if and only if
`secs(issued_at) - 60 <= secs(at) < secs(expires_at)`. The 60 seconds
allow for an agent whose clock is ahead of the server's; no allowance
applies to `expires_at`, so a request is usable for at most 360 seconds
of the server's time.

### 8.9 Result

- If `invalid` is set: verdict **INVALID**.
- Else if `indeterminate` is non-empty: verdict **INDETERMINATE**.
- Else: verdict **VALID**. Then the request signature was verified (Q3
  noted nothing), the chain was resolved and counted, QA, if it ran, noted
  nothing, and QT noted nothing.

A run is **halted** if it stopped at QB1 (`E_UNSUPPORTED_SPEC`), the only
halt of VerifyRequest.

## 9. Verification result

### 9.1 Definitions

**VALID** — the bundle is well-formed; the request is signed by its issuer,
the agent; it names the leaf of a chain of at most 8 resource delegations
whose root the owner signed (for a `did:warded` owner, with a key judged ok
against the presented key events, RFC-0002 §7.1), each signed by its issuer
and each issued by the audience of the previous one, the leaf's audience
being the agent; each link grants no more than its parent, kinds included;
the leaf grants this server, this action and, if named, this resource, and
the request names a bound agreement version exactly when the leaf is bound;
no link is revoked by its issuer in the bundle; if bound, the embedded
agreement bundle is VALID at `at`, within its validity period, of that
version, and has the owner and the counterparty among its participants; at
`at` the request is within its lifetime, the leaf is within its window, the
key state of a witnessed owner is fresh (RFC-0002 §7.6) and every
`check=status` link is fresh; a disclosed arguments object matches the
request's digest; nothing in the bundle was unsupported. *VALID
establishes, from the bundle, `at` and the supplied key history alone, that
the authority delegated by the owner named in the result, whoever that
actor is, covers this request at `at`* (§12.1). A result whose
`key_snapshots`, or whose `agreement.key_snapshots`, is not empty (§9.2)
also rests on the key snapshots listed there, and whoever supplied them
vouches for them (RFC-0002 §9.2). Anyone can create a key and issue a root,
so VALID establishes nothing about a particular resource or server until
the relying party has compared `owner` and `server` with the owner and the
server it recognizes (§11.2, §11.9).

**INVALID** — the bundle contains something that is wrong: malformed or
non-canonicalizable input, a schema violation (including an embedded
agreement or an arguments object that the request does not name); a request
signed by another key, or with a bad signature; an arguments object that
does not match the digest; a malformed, duplicated or badly signed
delegation or status; a malformed, duplicated, badly signed or unauthorized
key event, or one that breaks its identity's chain; a malformed, duplicated
or badly signed witness checkpoint; a chain that is malformed, amplifies
authority or changes kind, is out of scope for the request (another server,
action or resource, a consent delegation, a missing or extra agreement), or
contains a link revoked by its issuer; an agreement binding whose embedded
bundle is INVALID, is another version, or lacks the owner or the
counterparty as a participant. INVALID **depends only on the bundle bytes
and the supplied key history**, never on `at`, and is **permanent under
`warded/0.8`** for these inputs. As in RFC-0004 §9.1, a supplied key event
log acts as if its key events were in the bundle, a defect found only
against a supplied key snapshot is INDETERMINATE
(`E_KEY_SNAPSHOT_CONFLICT`), and a defect of the supplied key history alone
is a usage error (§8.1). Which statuses revoke what follows the key events
presented or summarized, so withholding, adding or supplying authentic key
events, or supplying a key snapshot, can turn a result into INVALID
`E_REVOKED`, or back (RFC-0002 §9.3). Which statuses revoke never follows
the witness checkpoints: a status of a witnessed owner revokes whether or
not its key state is fresh (RFC-0002 §7.4).

**INDETERMINATE** — no defect was found in what could be checked, but the
verifier cannot conclude that the authority covers the request: the bundle
declares a `spec` the verifier does not support (halt); the request, a key
event, a witness checkpoint, a delegation or a status uses an unsupported
`alg`, or a key event is of a reserved type; a link of the chain is
missing; the key that signed a link for its `did:warded` issuer is not
established by the presented key events, or a status is signed by a key
outside its issuer's presented chain, or a key event contradicts, or is not
authorized by, a key snapshot that the server supplied for the issuer of a
link or of a status (`E_KEY_SNAPSHOT_CONFLICT`); the bound agreement is not
established at `at` (its bundle is missing, INDETERMINATE, of an
unsupported `spec`, or not within its validity period); the request is not
yet valid or has expired at `at`; the leaf is not yet valid or has expired
at `at`; the owner is a witnessed `did:warded` identity that is not fresh
at `at`, because too few of its designated witnesses vouch recently enough
for the key events presented (`E_KEY_STATE_STALE`), or because one of them
vouches for a key event that the run lacks (`E_KEY_STATE_CONFLICT`); a
`check=status` link has no fresh status at `at`. Another bundle, or the
same bundle at another `at` or with more key history, may reach VALID.

Consumers MUST treat anything other than VALID as "not established", and
a server MUST NOT execute the operation (§11.2).

### 9.2 Result object

A verifier reports:

```json
{
  "verdict": "VALID | INVALID | INDETERMINATE",
  "error": "E_… or null",
  "request_id": "sha256:… or null",
  "owner": "did:key:… | did:warded:… | null",
  "agent": "did:key:… or null",
  "server": "did:key:… | did:warded:… | null",
  "action": "msg.send or null",
  "resource": "wa:… or null",
  "resources": ["wa:…", "…"],
  "args": "verified | undisclosed | none | null",
  "authority": { "chain": ["sha256:root…", "…", "sha256:leaf…"],
                 "status_times": ["2026-12-10T09:00:00Z", null] },
  "delegation_revocation": "fresh | unchecked | null",
  "key_revocation": "unsupported | unchecked | fresh",
  "identities": [
    { "identity": "did:warded:…", "tip": "sha256:…", "sequence": 1,
      "terminal": false, "fork": null, "compromised": [] }
  ],
  "key_basis": [
    { "actor": "did:warded:…", "key": "did:key:…", "basis": "superseded" }
  ],
  "key_freshness": [
    { "identity": "did:warded:…", "freshness": "fresh | stale | conflict",
      "witnessed_at": "2026-12-10T09:00:00Z or null" }
  ],
  "key_snapshots": ["sha256:…"],
  "agreement": { "verdict": "VALID", "error": null,
                 "version_id": "sha256:…", "window": "WITHIN_VALIDITY",
                 "key_snapshots": ["sha256:…"] }
}
```

| Field | VALID | INVALID | INDETERMINATE |
|---|---|---|---|
| `error` | `null` | the failing code | the **first** noted reason |
| `request_id` | set (Q1) | `null` | `null` if halted, else set |
| `owner` | `chain[0].issuer` | `null` | `chain[0].issuer` if the chain was resolved, else `null` |
| `agent`, `server`, `action` | `p.issuer`, `p.server`, `p.action` | `null` | `null` if halted, else as for VALID |
| `resource` | `p.resource`, or `null` if absent | `null` | `null` if halted, else as for VALID |
| `resources` | `leaf.resources` | `null` | `leaf.resources` if the chain was resolved, else `null` |
| `args` | the arguments state (Q5) | `null` | `null` if halted, else the arguments state |
| `authority` | `{chain, status_times}` | `null` | `{chain, status_times}` if the chain was counted, else `null` |
| `delegation_revocation` | computed (below) | `null` | computed if the chain was counted, else `null` |
| `key_revocation` | computed (below) | `"unsupported"` | `"unsupported"` if halted, else computed |
| `identities` | the reports (below) | `null` | `null` if halted, else the reports |
| `key_basis` | the entries (below) | `null` | `null` if halted, else the entries |
| `key_freshness` | the entries (below) | `null` | `null` if halted, else the entries |
| `key_snapshots` | the list (below) | `null` | `null` if halted, else the list |
| `agreement` | the summary (below) if QA ran, else `null` | `null` | the summary if QA ran, else `null` |

When the chain was resolved and the run is not INVALID, C11 to C14 passed,
so the leaf is a resource delegation and has `resources`. `resources` is
the leaf's `resources` array, in the order of its bytes.

`authority`, when set, has exactly the keys `chain` (the `delegation_id`
values from root to leaf) and `status_times` (RFC-0003 §10.3: for each
link, `null` if its `check` is `"none"`, otherwise the greatest
`issued_at` among the usable statuses that make it fresh at `at`).
`delegation_revocation`, when computed, is `"unchecked"` if at least one
link of the chain has `revocation.check == "none"`, and `"fresh"`
otherwise.

`key_revocation`, when computed, considers the one actor whose signature
the result relies on, the owner, and only if the chain was counted
(RFC-0002 §9.4):

- `"fresh"` if the chain was counted and `owner` is a witnessed
  `did:warded` (RFC-0002 §6.4): it was then fresh at `at`, since QT counts
  no chain of a witnessed owner that is not;
- `"unchecked"` if the chain was counted and `owner` is a `did:warded`
  without witnesses;
- `"unsupported"` otherwise.

The agent and the issuers of non-root links are delegates, whose
compromise is handled by revoking their delegations and reported by
`delegation_revocation`.

`identities`, `key_basis`, `key_freshness` and `key_snapshots`, when set,
are computed as in RFC-0004 §9.3 from the KeyState calls of this run (at D9
and S8), whether or not the chain was counted; `key_freshness` also reads
the usable checkpoints of the request bundle, and `at`, and `key_snapshots`
lists the supplied key snapshots whose `identity` has a report in
`identities`. For a bundle in which every actor is a `did:key`, the four
are `[]`. All four are those of the run of the request bundle only. The
embedded agreement run judges its own identities, and `key_snapshots` does
not list a key snapshot of an identity that only that run judged, for
example the counterparty: the summary below lists it.

The `agreement` summary, when QA ran, has exactly the keys `verdict`,
`error`, `version_id`, `window` and `key_snapshots`, copied from the
embedded result `r`; if QA ended at its step 1 (no embedded bundle), all
five are `null`. `agreement.key_snapshots` is therefore the list that
RFC-0004 §9.3 gives for the embedded run, in the same form and order: the
supplied key snapshots whose `identity` has a report in `r.identities`,
`[]` if there is none, and `null` if that run halted (RFC-0004 B1 or A7.1).
It shows that the agreement was judged with a key snapshot, and with which
one. Neither list is derived from the other or merged with it: a key
snapshot of an identity that both runs judged, as they usually do for a
`did:warded` owner, is in both, and one of an identity that a single run
judged is in the list of that run only. The summary repeats nothing else of
the embedded run's key state: VerifyBundle on the embedded bundle, at the
same `at` and with the same key history, gives its `identities`,
`key_basis` and `key_freshness`. In an INVALID result both `key_snapshots`
and `agreement` are `null`, so neither list shows. The counterparty is not
repeated: it is `leaf.counterparties[0]`, which a relying party reads from
the leaf in the bundle (§11.2).

An implementation MAY add a non-normative human-readable `detail` string,
at the top level only. Conformance compares the parsed result with exactly
the key set above (plus the optional `detail`, which is ignored) and every
other field exactly.

## 10. Error codes

| Code | Class | Step |
|---|---|---|
| `E_SIZE`, `E_UTF8`, `E_JSON`, `E_STRING`, `E_NUMBER`, `E_DUPLICATE_KEY`, `E_DEPTH` | INVALID | P1 |
| `E_SCHEMA` | INVALID | QB1, QB2, Q1, Q5, K1, CP1, D1, S1 |
| `E_KEY` | INVALID | Q2, K2, CP2, D2, D5, S2, S4 |
| `E_SIGNER_MISMATCH` | INVALID | Q2, CP4; D5, S4 (`did:key` actors only) |
| `E_VALIDITY` | INVALID | D3 |
| `E_DUPLICATE_KEY_EVENT` | INVALID | K3 |
| `E_KEL` | INVALID | K7, K9 |
| `E_KEL_AUTHORITY` | INVALID | K7, K9 |
| `E_DUPLICATE_CHECKPOINT` | INVALID | CP3 |
| `E_DUPLICATE_DELEGATION` | INVALID | D4 |
| `E_DUPLICATE_REVOCATION` | INVALID | S3 |
| `E_SIGNATURE_ENCODING` | INVALID | Q4, K5, CP6, D7, S6 |
| `E_SIGNATURE` | INVALID | Q4, K6, CP7, D8, S7 |
| `E_REQUEST_ARGS` | INVALID | Q5 |
| `E_AUTHORITY_CHAIN` | INVALID | C10, C11 |
| `E_AMPLIFICATION` | INVALID | C12 |
| `E_SCOPE` | INVALID | QS |
| `E_REVOKED` | INVALID | C14 |
| `E_AGREEMENT` | INVALID | QA |
| `E_UNSUPPORTED_SPEC` | INDETERMINATE (halt) | QB1 |
| `E_UNSUPPORTED_KEY_EVENT` | INDETERMINATE | K1 |
| `E_UNSUPPORTED_ALG` | INDETERMINATE | Q3, K4, CP5, D6, S5 |
| `E_KEL_MISSING` | INDETERMINATE | S8, C10 (recorded at D9) |
| `E_KEY_UNKNOWN` | INDETERMINATE | S8, C10 (recorded at D9) |
| `E_KEY_COMPROMISED` | INDETERMINATE | C10 (recorded at D9) |
| `E_KEL_DUPLICITY` | INDETERMINATE | C10 (recorded at D9) |
| `E_KEY_SNAPSHOT_CONFLICT` | INDETERMINATE | S8, C10 (recorded at D9) |
| `E_AUTHORITY_MISSING` | INDETERMINATE | C10 |
| `E_AGREEMENT_UNCONFIRMED` | INDETERMINATE | QA |
| `E_REQUEST_NOT_YET_VALID` | INDETERMINATE | QT |
| `E_REQUEST_EXPIRED` | INDETERMINATE | QT |
| `E_AUTHORITY_NOT_YET_VALID` | INDETERMINATE | QT (C15) |
| `E_AUTHORITY_EXPIRED` | INDETERMINATE | QT (C15) |
| `E_KEY_STATE_STALE` | INDETERMINATE | QT (C15) |
| `E_KEY_STATE_CONFLICT` | INDETERMINATE | QT (C15) |
| `E_REVOCATION_STALE` | INDETERMINATE | QT (C15) |

`E_REQUEST_ARGS`, `E_AGREEMENT`, `E_AGREEMENT_UNCONFIRMED`,
`E_REQUEST_NOT_YET_VALID` and `E_REQUEST_EXPIRED` were introduced in
`warded/0.7` and are produced only by VerifyRequest; RFC-0004 and RFC-0005
never produce them. The codes of RFC-0004 §11 that concern agreements and
consents (`E_DUPLICATE_PARTICIPANT`, `E_UNKNOWN_PARTICIPANT`, `E_LINEAGE`,
`E_PARTICIPANT_DROPPED`, `E_DEPENDENCY`, `E_WRONG_AGREEMENT`,
`E_NOT_PARTICIPANT`, `E_ROLE_MISMATCH`, `E_DUPLICATE_CONSENT`,
`E_LINEAGE_MISSING`, `E_UNSUPPORTED_CONSENT_RULE`, `E_PARTY_KEY`,
`E_CONSENT_MISSING`) are never the `error` of a VerifyRequest result; they
can appear in the `error` of its `agreement` summary, which comes from the
embedded RFC-0004 run. A supplied key history that fails H1–H6 has no code:
it is a usage error (§8.1).

## 11. Server obligations

These rules bind a server that relies on VerifyRequest to authorize
operations. A verifier cannot check them and does not try.

### 11.1 Assembly

- A server MUST assemble every request bundle itself, from objects it
  holds: the delegations, statuses, key events, witness checkpoints and
  agreement bundles that reached it through its owner's channel (for
  example a command line used by the owner), and the key events and
  checkpoints that it obtained itself (RFC-0002 §9.3), never from material
  supplied with the request. Only the request envelope, and what its
  profile needs to rebuild the arguments object (for example a salt), come
  with the request. The key history it supplies (§8.1) comes from the same
  sources, and holds only key snapshots that it made itself (RFC-0002 §8.2)
  or that a source it trusts for everything about the identity gave it
  (RFC-0002 §5.12).
- It SHOULD check each object when it stores it (signature, schema, key
  state), so that one defective object cannot make every later request
  INVALID (bundle poisoning, §13).
- When the owner is a `did:warded`, it SHOULD NOT store a delegation or a
  status that the owner signed with a key that the key events it already
  holds show superseded or declared compromised. A superseded key keeps
  signing statements that count (RFC-0002 §9.2), so whoever holds a
  retired device key could otherwise keep minting fresh authority; the
  owner signs new delegations and statuses with its current key. Objects
  stored before keep counting as RFC-0002 judges them (§13, key
  compromise).
- It MUST include every revocation status it holds that is issued by the
  issuer of a link of the chain and lists that link in `revoked`, so that
  a revocation it holds always applies. It SHOULD include, for each link
  whose `check` is `"status"`, the status with the greatest `issued_at`
  not later than `at` (the time it will pass to VerifyRequest) among those
  it holds from that link's issuer that list the link in `active`, so that
  the link can be fresh: a status dated after `at` never makes a link
  fresh at `at` (RFC-0003 §9), and would otherwise displace one that does.
  It MAY include other statuses of those issuers. Statuses are
  deduplicated by `status_id`. If the statuses it MUST include exceed the
  limit of §5.1 (32), it MUST refuse the request rather than leave one
  out. A status left out under this rule revokes no link of the chain:
  leaving it out can remove a proof of freshness, which fails closed
  (C15), but never a revocation that the server holds.
- For every `did:warded` issuer of the chain, it presents every key event
  it holds for that identity, from its inception to the latest ones it
  holds, closed under `prev` and deduplicated by `event_id` (§5.2), never
  only the newest: in the request bundle, or as supplied key history
  (§8.1), which also serves the embedded agreement bundle. A key snapshot
  of the older ones can replace them, together with every later one it
  holds, every fork branch, and the older rotations that seal an object of
  the bundle (RFC-0002 §5.12, §11).
- If the latest of those key events designates witnesses, it includes,
  from each of them, the checkpoint with the greatest `issued_at` not later
  than `at` among those it holds: a checkpoint dated after `at` is ignored
  (RFC-0002 §7.6). If it holds a checkpoint of one of them whose `head` it
  lacks, it SHOULD obtain and include the missing key events, and
  otherwise include that checkpoint rather than drop it: it is evidence
  that a key event is withheld (`E_KEY_STATE_CONFLICT`), which the server
  would hide from itself (RFC-0002 §5.9). Without checkpoints recent
  enough for the owner's maximum age, every request under a chain of that
  owner is INDETERMINATE (`E_KEY_STATE_STALE`), which fails closed.
- When the leaf has `agreements`, it includes the RFC-0004 bundle it holds
  for the version `p.agreement`, with the key events of that bundle's
  actors, there or in the supplied key history, with that bundle's own
  witness checkpoints, and with the statuses it holds that revoke a
  delegation of that bundle, under the same rules.

### 11.2 Deciding

A server MUST NOT execute an operation unless all of the following hold:

1. VerifyRequest on the bundle it assembled, with its own current time as
   `at`, is VALID;
2. `result.server` is the server's own identifier;
3. `result.owner` is an actor that the server recognizes as controlling
   every resource the operation concerns, for example an owner identifier
   pinned in its configuration by the owner (handoff §5.1): the resource
   `result.resource` when it is not `null`; when it is `null`, every
   resource to which the server restricts the operation, which are
   elements of `result.resources` (§11.6). The root's issuer chose
   `resources`, so a server that recognizes more than one owner checks
   each resource against the owner of that resource;
4. `result.action` is the action that its profile assigns to the
   operation, and `result.resource` is the operation's target as its
   profile writes it, or `null` for an operation that its profile defines
   on the granted set (§11.6); an operation on one resource is refused
   without a `resource`;
5. its own access control allows the operation: local policy, limits and
   any human confirmation, unchanged. A VALID result is necessary, never
   sufficient (ADR-0006).

The agreement binding is an optional restriction that an issuer of the
chain chooses (the owner, or a delegate narrowing its grant):
VerifyRequest checks it only when the leaf is bound, and an unbound leaf
gives `result.agreement: null`. A server whose policy or profile requires
an operation to be bound to an agreement MUST also refuse it unless
`result.agreement` is set, its `version_id` is a version the server
accepts for the operation, and the counterparty of the leaf in the bundle
it assembled (`leaf.counterparties[0]`) is the one it expects.

A bound version keeps permitting requests while it is VALID and within its
validity period at `at`, whatever later versions or resolutions exist:
VerifyRequest sees only the embedded bundle, and `supersession` is
unchecked (RFC-0004 §10.2). A server that needs the bound version to be
current obtains currency by other means (RFC-0004 §13); for example it MAY
refuse a bound request when it holds a VALID later version whose lineage
contains the bound version, or a VALID agreement whose `resolves` names
it. Ending the binding's agreement does not end the delegation: its issuer
revokes it.

A server MAY apply stricter rules (for example a shorter maximum lifetime,
refusing a `check=none` link, requiring `key_revocation: "fresh"`, or an
age shorter than the owner's `max_age` for the `witnessed_at` of
`key_freshness`); it then refuses requests that VerifyRequest finds VALID,
never the reverse.

### 11.3 Arguments

A server MUST execute only the operation whose arguments object, the one
that its profile defines for the operation, built by the server from the
operation as it will execute it (with the salt supplied with the request,
if its profile uses one), has the digest `p.args`. The parameters that the
profile leaves unbound (§7) are not covered. A server whose profile
defines an arguments object for an operation MUST refuse a request for
that operation without `args`.

The server checks the digest itself whenever the bundle does not disclose
the object. It MAY put the object in the bundle, so that Q5 checks it and
the result says `"verified"`. A server whose records must not contain the
arguments (§14) verifies the bundle without them, so that the result says
`"undisclosed"`, checks the digest itself, and records exactly the bytes
it verified (§11.8).

### 11.4 Single use

A server MUST execute each request at most once. Before executing, it
records `request_id`, durably and atomically with its decision to execute,
and it refuses a request whose `request_id` it has recorded. It MUST keep
each record at least until `secs(p.expires_at) + 60` by its own clock;
after `expires_at` the request is INDETERMINATE at QT, and the 60 seconds
cover small adjustments of the server's clock.

A server that deletes records MUST keep, durably, the greatest
`expires_at` among the records it has deleted, never lowering it, and
MUST refuse every request whose `expires_at` is not later than that value.
A request whose record was deleted is then refused even if the server's
clock is later set back; a request within its lifetime at the server's
time is refused by this rule only if the clock went back more than 60
seconds after a deletion, which fails closed.

A server identifier names one single-use store: all instances that act
under the same identifier (replicas, or a copy restored on another host)
MUST share their records, or each needs its own identifier, listed in
`servers` like any other server.

A request that waits for a decision (for example a human confirmation)
MAY be recorded as pending. A pending `request_id` is never executed
twice: a server MAY accept it again only to complete the decision it is
pending for, and refuses any other presentation of it. A server SHOULD
record as consumed a `request_id` whose operation a human declined, or
that ended without execution after a confirmation, so that one request
never reaches a human twice.

### 11.5 Waiting and re-verification

A server that does not execute immediately after verifying, for example
while it asks a human to confirm, MUST verify again immediately before
executing, at its then current time and with the objects and the key
history it then holds, and MUST NOT execute unless that result is VALID. A
revocation, a stale status, a stale key state of the owner, the end of the
leaf's window, the end of the request's lifetime or a change of the bound
agreement during the wait therefore stops the operation. The 300-second
lifetime bounds the wait. A server SHOULD check the request's remaining
lifetime immediately before it asks a human, and refuse without asking when
too little remains for a confirmation (its profile sets the threshold). A
request that expires while a human is asked is not a decision by that
human.

### 11.6 Operations on sets

When the request has no `resource`, the server MUST restrict the
operation, and everything it returns, to the resources listed in
`result.resources` that it recognizes `result.owner` as controlling
(§11.2, item 3). `result.resources` is the list of the one leaf the
request names; a server profile says how an agent with several leaves
chooses the one it names.

### 11.7 Refusals

A server SHOULD run VerifyRequest before any step that reaches a human or
reveals anything about the resource, and SHOULD refuse a request whose
result is not VALID without asking a human. It MAY return the verdict and
the code to the requester.

### 11.8 Records

A server that keeps records of its decisions SHOULD keep the exact bundle
bytes it verified, the `at` it used, the key history it supplied and the
result. Anyone can then run VerifyRequest on those bytes, at that `at` and
with that key history, and obtain the same result (§8.1). Such a record
shows what the bytes held at `at` established. It does not show that the
server enforced its decision, nor that the request was executed only once,
and a revoking status added later makes the same request INVALID (§12.4).
Records therefore keep the bytes as they were held at `at`, and their
result reads "VALID on the bytes held at `at`".

The documents of a supplied key history rarely change between two requests.
A server can keep each document once, and name it in each record by the
SHA-256 digest of its bytes, in the order in which it supplied them
(RFC-0002 §9.7). A record whose result rests on key snapshots, listed in its
`key_snapshots` or in its `agreement` summary (§9.2), rests on them too: the
server keeps the key event logs that they summarize as well, so that whoever
checks the record can make each key snapshot again and compare `snapshot_id`
(RFC-0002 §8.2), or supply the logs instead.

The recorded bytes are exactly the bytes the server verified: a server that
verified a bundle without the arguments object (§11.3) records it without
them, and its record reads `args: "undisclosed"`. If a matching arguments
object is disclosed later (an object whose digest is `p.args`, added as the
member `args`), VerifyRequest on the bytes with it, at the same `at` and
with the same key history, gives the same result except `args: "verified"`,
provided the bundle still passes P1. The record and the outcome it declares
(executed, refused, declined) are the server's declarations; only the bytes
are signed.

A verifier supports one bundle `spec` value, so a verifier of a later
version halts on a recorded bundle at QB1 (INDETERMINATE,
`E_UNSUPPORTED_SPEC`). That is not a different result. The record is
reproduced with a verifier of the bundle's own `spec` value (RFC-0004
§14.1, archival verification). Tools that re-check records SHOULD report a
bundle of another `spec` value as such, not as a mismatch.

### 11.9 Other relying parties

Anyone else who uses a result as evidence of authority over a resource, for
example an auditor or a tool that re-checks a server's records, MUST
compare `result.owner` and `result.server` with the owner and the server it
expects, for example those of the server whose records it checks. Anyone
can create a key and issue a root to an agent it controls: the result is
then VALID and names that key as `owner` (§9.1). Tools that report results
SHOULD accept an expected owner and server and report a mismatch, and
otherwise label the result as not compared with any owner. This comparison
is outside VerifyRequest, whose result depends only on the bytes, `at` and
the supplied key history.

Nor does such a party take over the trust of another in a key snapshot. A
result that rests on one is evidence for it only after it verified again
with key event logs, or with key snapshots that it made from them (RFC-0002
§5.12, §9.7). For a bound request it reads both lists: an empty
`key_snapshots` does not show that the result rests on none, since
`agreement.key_snapshots` may name some (§9.2).

## 12. Meaning and limits

### 12.1 What VALID establishes

A VALID result establishes, from the bundle, `at` and the supplied key
history alone, that:

- the owner named in the result, whoever that actor is, signed the root of
  a chain of at most 8 resource delegations (with its own key for a
  `did:key`; for a `did:warded`, with a key judged ok against the presented
  key events), each signed by its issuer and each issued by the audience of
  the previous one;
- the agent, the audience of the leaf, signed this request;
- each link grants no more than its parent (actions, servers, resources,
  agreements, counterparties, delegation depth, validity window), and no
  link changes the kind of the chain;
- the leaf grants this server and this action, and this resource if the
  request names one;
- if the arguments object was disclosed, it is the one the request names;
- no status in the bundle from a link's issuer revokes that link;
- at `at`, the request is within its lifetime, every link is within its
  window, and every `check=status` link is listed as active by its issuer
  in a status declared no later than `at` and no earlier than `max_age`
  seconds before it;
- if the owner is a witnessed `did:warded` identity, a threshold of the
  witnesses it designated vouch, at most the maximum age it chose before
  `at`, for key events that the bundle or the supplied key history holds,
  and no checkpoint in the bundle by one of them, dated at or before `at`,
  names a key event that both lack (RFC-0002 §7.6, §9.1);
- if the leaf is bound to an agreement, the embedded bundle of that exact
  version is VALID at `at` and within its validity period, and lists the
  owner and the counterparty among its participants.

### 12.2 What VALID does not establish

- **Not authority over a particular resource.** VALID says that the owner
  named in the result delegated this authority, and anyone can issue a
  root. Until `owner` is compared with the actor that controls the
  resource and `server` with the server expected (§11.2, §11.9), the
  result shows nothing about any particular resource or server.
- **Not a decision.** The server still checks that it is the server named,
  that the owner controls the resource, or each resource of a set
  operation (§11.6), that the action and resource are the operation's, and
  applies its own rules (§11.2).
- **Not single use.** See §12.3.
- **Not the arguments, if undisclosed.** With `args: "undisclosed"`, the
  verifier checked nothing about them; the server checks the digest
  (§11.3). With `args: "none"`, the request binds no arguments.
- **Not the parameters the profile leaves unbound.** The digest covers the
  arguments object that the profile defines, and nothing else of the
  operation (§7, §11.3).
- **Not durability.** Revocation is retroactive (§12.4); and the same
  bundle verified at a later `at` is INDETERMINATE once the request, the
  leaf or the freshness of a status, or of a witnessed owner's key state,
  has expired.
- **Not that no revocation exists elsewhere.** Only statuses in the bundle
  count; freshness bounds how old the newest positive status may be, not
  whether a newer revoking one exists (RFC-0003 §11.2).
- **Not that no key was compromised.** A `did:key` owner cannot rotate or
  declare a compromise (`key_revocation: "unsupported"`); for a
  `did:warded` owner, only the declarations that the bundle or the supplied
  key history holds apply. Without witnesses, nothing shows that a
  declaration was withheld (`"unchecked"`); for a witnessed owner,
  withholding one stops helping the maximum age after enough of its
  witnesses accepted it (`"fresh"`, RFC-0002 §9.3), provided that the
  witnesses follow their rules and received it. A theft that the owner has
  not declared is visible in neither case. A key retired by a soft rotation
  keeps signing delegations and statuses that count (`key_basis` lists it
  as `"superseded"`) until a hard rotation declares it compromised (§13). A
  stolen agent key signs requests that count until the agent's delegation
  is revoked or expires.
- **Not that the times are true.** `issued_at` is a declaration. The
  lifetime limits use of a request only through the server's `at`.
- **Not more than RFC-0004 for a bound agreement.** The binding shows that
  the agreement version is accepted by all its participants and within its
  declared validity at `at` (RFC-0004 §9.1). It does not show that the
  version is current (`supersession` is unchecked: a later version or a
  resolution does not end the binding, §11.2), that its dependencies
  hold, that the counterparty consented to this operation, or that the
  resource belongs to the counterparty: only the server profile relates
  resources to actors.
- **Not who runs the agent.** See §12.5.

### 12.3 Replay is not verifier-checkable

VerifyRequest is a pure function of the bytes, `at` and the supplied key
history (§8.1): it cannot know whether the same request was presented
before. A request copied in transit or in a log verifies VALID again for as
long as it is within its lifetime. Single use is therefore an obligation of
the server (§11.4), which records `request_id`. With it, and provided the
server's records are shared by every instance acting under its identifier
and are never rolled back (§11.4, §13), a captured request can be executed
at most once, within its lifetime (at most 360 seconds of the server's
time), with exactly its arguments digest, at the one server it names, and
under its one leaf. Conformance vectors cannot test single use, since the
verifier holds no state; the test suite of each server covers it.

### 12.4 Retroactive revocation

Revocation is a union over the statuses of the bundle and does not compare
times (RFC-0003 §8). A status that revokes a link therefore makes every
request made through that link INVALID `E_REVOKED`, including requests
that were VALID, and were executed, before the status was signed.
Verifying with an earlier `at` does not change this. The reason is the same
as for delegated consent (RFC-0003 §11.3, ADR-0005): no verified time
exists, so "revoked after the operation" and "operated without authority,
with a backdated `issued_at`" cannot be told apart. A prospective rule
would compare declared times, which the holder of a stolen key can choose,
and would break the property that statuses are never ordered. Records keep
the bytes as held at `at` (§11.8). Durable evidence of past operations
awaits time evidence (EPIC 5).

### 12.5 The same-user boundary

An agent is a key. A VALID request proves that the holder of the agent's
key signed it, and nothing about which software, model or person holds
that key. Any process able to use the agent's key can sign requests within
the agent's grants; on a personal computer this typically includes every
process of the same user, for example by starting the agent's signing
relay. What delegation provides is least authority per agent, expiry,
revocation that takes effect at the next verification, refusal before
any prompt, and decisions that independent verifiers can check again. It
does not isolate an agent from software running as the same user.

(Informative.) Server profiles and products that describe agent authority
are expected to state this limit. The warded-mcp profile uses this
sentence (ADR-0010): "An agent is a key: any program running as the same
user can act within that agent's grants. Warded gives each agent least
authority, expiry and revocation, not isolation from other software of
the same user."

## 13. Security considerations

- **Cross-kind amplification.** A consent delegation must never become
  authority over resources, nor a resource delegation authority to
  consent. The kind is fixed by the root: a child has `servers` if and
  only if its parent has (C12, `E_AMPLIFICATION`); a resource leaf fails
  consent scope (RFC-0003 C13, `E_SCOPE`); a consent leaf fails request
  scope (QS, `E_SCOPE`); and the `agreement` namespace of actions is
  forbidden in resource delegations and in requests (D1, Q1). Vectors
  cover each case in both verifiers.
- **Confused deputy.** A request names one server, which must be in the
  leaf's `servers` (QS), and the server checks that it is the server named
  (§11.2). A request captured at one server cannot be executed at another,
  and a delegation for one server grants nothing at another, even when two
  servers give the same strings the same meaning.
- **Replay.** Bounded by single use at the server and by the 300-second
  lifetime (§12.3, §11.4). The nonce makes two requests with the same
  content distinct.
- **Arguments.** The digest binds the request to one arguments object.
  Without disclosure the verifier checks nothing; the server, which
  executes the operation, recomputes the digest (§11.3).
- **Withholding and replay of statuses.** As RFC-0003 §9 and §12: a
  withheld revocation is bounded by `max_age` for issuers that follow
  RFC-0003 §5.3. A server that holds a revoking status includes it
  (§11.1), so a revocation it received applies at its next verification,
  including the re-verification after a confirmation (§11.5).
- **Withholding of the owner's key events.** A server whose store lacks a
  key event that declares a compromise accepts what the compromised key
  signed. For an owner without witnesses this has no bound
  (`key_revocation: "unchecked"`). For a witnessed owner it ends the
  maximum age after enough witnesses accepted the event, since the
  checkpoints of the earlier state are then too old, or name an event the
  server lacks (QT.2, RFC-0002 §9.3). The bound assumes that the owner
  delivers its key events to its witnesses, that the witnesses are honest,
  that the last key event of the owner that the server knows designates
  witnesses, and that the run has no fork from a state without witnesses,
  which m rotation keys of that state can sign. If that event designates
  none, or with such a fork, the owner is judged as one without witnesses:
  the result says `"unchecked"`, never `"fresh"`. A key event that the
  server holds and presents at every verification (§11.1) can no longer be
  withheld from it (RFC-0002 §9.3).
- **Trusted key snapshots.** A key snapshot that a server supplies decides
  which keys are op keys of the owner: a false one lets whoever made it
  sign authority in the owner's name at that server. A server therefore
  makes its own, never takes one that came with a request (§11.1), and
  protects the stored ones as it protects the owner identifier that it
  recognizes (§11.2): changing either lets someone else sign for the owner.
  `key_snapshots` in the result names those of the identities that the run
  of the request itself judged, and `agreement.key_snapshots` those of the
  identities that the embedded agreement run judged (§9.2).
  Key event logs need no such trust.
- **Rollback of the server's store.** A server whose store is rolled back
  to before a revocation keeps accepting the revoked delegation only until
  the delegation's last positive status is older than `max_age`, or its
  window ends; one rolled back to before a compromise declaration of a
  witnessed owner accepts what the declared key signed only until the
  checkpoints it holds are older than the owner's maximum age. A rollback
  of its single-use records (§11.4), for example a restored database or
  virtual machine snapshot, lets a request that is still within its
  lifetime execute a second time; so does a clock set back by more than 60
  seconds at a server that deletes records without keeping the mark of
  §11.4. Both exposures end with the request's lifetime (at most 360
  seconds of the server's time, §8.8).
- **Time is supplied, not read.** The server passes its own current time
  as `at` (§11.2); passing an older `at` to make an expired request or
  link count is a misuse that this specification cannot prevent.
- **Bundle poisoning.** Anyone who can add an element to what a server
  assembles can make the bundle INVALID. This never produces a false
  VALID; servers check objects when they store them (§11.1).
- **Key compromise.** A thief of the owner's `did:key` can sign
  delegations and statuses for both kinds of authority, and nothing
  detects it. A `did:warded` owner can declare a key compromised in a hard
  rotation; the delegations that key signed then stop counting unless
  sealed or re-signed (RFC-0002 §7, RFC-0003 §11.4), but only in bundles
  that carry the declaration, whose withholding is bounded for a witnessed
  owner only (above). A soft rotation does not stop the key it retires:
  that key keeps signing delegations, and statuses that keep them fresh,
  that count (RFC-0002 §9.2). An owner who loses or retires a device key
  therefore declares it compromised in a hard rotation, sealing the
  statements of that key that must keep counting, before it issues new
  resource delegations; servers do not store new objects signed by a key
  they know to be superseded (§11.1). A thief of an agent key signs
  requests within the agent's grants until they are revoked or expire.
- **Agreement binding.** The embedded bundle is verified with its own key
  events and the supplied key history, at the server's `at`. A revocation
  of a consent delegation used in the embedded bundle makes it INVALID, and
  the request INVALID `E_AGREEMENT`, once the revoking status is in the
  embedded bundle; a server includes the revoking statuses it holds there
  too (§11.1).
- **Agreements across protocol versions.** A request is bound to an
  exact `version_id` (§8.7). A request bound to a `warded/0.7` version,
  with that version's own `warded/0.7` bundle embedded, halts the embedded
  run at RFC-0004 B1: QA notes `E_AGREEMENT_UNCONFIRMED`, and the request
  is INDETERMINATE, so the server fails closed. Once the participants have
  carried the agreement forward (RFC-0004 §10.2), the owner re-issues the
  resource delegation with the `version_id` of the carry-forward, whose
  bundle may hold the `warded/0.7` versions as lineage elements; the
  `agreement_id` is unchanged. A resource delegation, status or request
  made under `warded/0.7` is `E_SCHEMA` (D1, S1, Q1): none is accepted
  across the bump.
- **Unsupported features fail safe.** A different `spec` (QB1) and an
  `alg` other than `Ed25519` on the request (Q3), a key event, a witness
  checkpoint, a delegation or a status yield INDETERMINATE when the object
  otherwise fits the schema, and so does a key event of a reserved type
  (K1); any other unknown member, shape or value is `E_SCHEMA`.
- **Nonce quality.** Verifiers cannot check that a request's `nonce` is
  random. A reused nonce with identical content yields the same
  `request_id`, which single use then refuses.
- **Denial of service.** Size, depth and array limits bound verifier work
  (§5.3).

## 14. Privacy considerations (AN-008)

- A request reveals its agent, server, action and resource, and the
  identifier of its leaf. A resource delegation reveals every server and
  resource it lists, which may be contact identifiers such as phone
  numbers. Request bundles and records are therefore private by default;
  a server that exports them warns its owner.
- Arguments enter a request only as a digest. When an argument has low
  entropy, for example a short message, the digest alone can be inverted
  by guessing; profiles put a random salt in the arguments object, and
  keep the object, and the salt, apart from records unless the owner
  chooses to disclose them. A server that does so verifies its bundles
  without the arguments object and checks the digest itself (§11.3), so
  that its records hold exactly the bytes it verified (§11.8).
- Owners SHOULD issue narrow resource delegations, listing only the
  resources an agent needs. Keyed digests of resource identifiers, which
  would keep them out of exported records, are deferred (ADR-0010).
- The witness checkpoints of a request bundle reveal the owner's
  witnesses, which its key events already list, and when it was last
  witnessed. A server that asks witnesses for checkpoints reveals to them
  its interest in the owner; receiving them from the owner avoids this
  (RFC-0002 §10).

## 15. Invariants covered

| Invariant | How it is enforced | Steps |
|---|---|---|
| NEG-005 delegation cannot amplify | Subset attenuation of actions, servers, resources, agreements, counterparties, depth and validity; the kind of a chain is fixed by its root | C12, RFC-0003 §7.8 |
| NEG-010 explicit revocation freshness | Positive freshness per link (`max_age`), `status_times` and `delegation_revocation` in the result; `key_revocation` for the owner and, for a witnessed owner, freshness of its key state with the maximum age it chose, reported in `key_freshness` | QT (C15), §9.2 |
| NEG-012 verifiable evidence provenance | A request bundle and its result can be verified again by any implementation, from the bytes, `at` and the supplied key history alone; a relying party compares the owner and the server with those it expects | §8.1, §11.8, §11.9 |
| AN-007 declarations vs facts | `issued_at` is a declaration; the lifetime is judged at the server's `at` | QT, §12.2 |
| AN-008 privacy | Arguments as a salted digest; narrow delegations | §14 |
| Principle 3.3 least authority | Exact actions, servers and resources per delegation; one operation per request; no wildcard; no open-ended root | D1, QS |
| Principle 3.4 revocability | Only a link's issuer revokes it; one status can revoke delegations of both kinds; revocation applies at the next verification, including after a human confirmation | C14, §11.5 |
| Handoff §10: replay protection, capability scope enforcement, expiration; the resource server enforces access control | Single use at the server, scope, lifetime and windows checked by every verifier; VALID necessary, never sufficient | §11, QS, QT |
| Handoff §12 steps 12–13: a revoked capability blocks the operations that require it | A status that revokes a link makes every request through it INVALID `E_REVOKED`, and the server does not execute | C14, §11.2, §11.5 |

## 16. Version history

- `warded/0.8` (milestone M6, ADR-0011, ADR-0012 and ADR-0013, maintainer
  decisions of 2026-12-10): `warded/0.7` is superseded; a `warded/0.8`
  verifier halts on a `warded/0.7` request bundle at QB1
  (`E_UNSUPPORTED_SPEC`).
  - `spec` is `"warded/0.8"` in the request bundle, the request, every
    delegation and status, and the embedded RFC-0004 bundle (RFC-0004
    §14.1), whose lineage elements may carry `"warded/0.7"` (§3).
    Requests, delegations and statuses are re-issued under `warded/0.8`,
    never re-minted. §8.7 step 5 states that the embedded agreement passed
    A1 in current mode; §11.8 gains the paragraph on records of another
    `spec` value; §13 gains the item on agreements across protocol
    versions.
  - Witness checkpoints (M2b.1): new optional member
    `witness_checkpoints` of the request bundle (§5.1, QB2), new steps
    CP1–CP7 between K9 and D1 (§8.5), and the key-state freshness of a
    witnessed owner in QT.2, with the codes `E_DUPLICATE_CHECKPOINT`
    (INVALID), `E_KEY_STATE_STALE` and `E_KEY_STATE_CONFLICT`
    (INDETERMINATE). `key_revocation` may now be `"fresh"`; new result
    key `key_freshness`, after `key_basis` (§9.2). New bounds (§5.3). The
    server includes the checkpoints it holds (§11.1).
  - Supplied key history (RFC-0002 §6.6, ADR-0013): new optional input of
    VerifyRequest (§8.1), checked once by H1–H6 before P1 (a failure is a
    usage error), read by K1–K9 (§8.5) and by the embedded agreement run
    (QA step 2). New code `E_KEY_SNAPSHOT_CONFLICT` (INDETERMINATE), at S8
    and C10; new result key `key_snapshots`, after `key_freshness`, and new
    key `key_snapshots`, the last one, of the `agreement` summary, for the
    embedded run (§9.2).
    INVALID now depends on the bundle bytes and the supplied key history
    (§9.1). A server presents the key events it holds in the bundle or as
    key history (§11.1), and its records keep that history (§11.8). New
    bounds (§5.3).
  - The request object and the tags of §6 are unchanged. Changed outcomes
    for existing inputs, with no supplied key history: none, apart from
    `spec`, the identifiers derived from it (including the `event_id` of a
    rotation that seals a re-issued statement), the order of arrays sorted
    by them, and the new keys `key_freshness` and `key_snapshots`, which
    are `[]` (or `null` where `identities` is `null`) for every request
    bundle without a witnessed key event and every call without a key
    snapshot, that of the `agreement` summary included (`[]`, or `null`
    where the embedded run is absent or halted).
  - Every `request/` vector is re-minted under `warded/0.8`; vectors that
    used `warded/0.8` as an unsupported `spec` value now use
    `warded/0.9`; new vectors cover witnessed owners and the supplied key
    history (`testvectors/README.md`).
- `warded/0.7` (milestone M5, ADR-0010, maintainer decisions of
  2026-12-09): first version of this document: the request and the request
  bundle, the tags `warded/v1/request`, `warded/v1/request-id` and
  `warded/v1/request-args`, VerifyRequest (P1, QB1–QB2, Q1–Q5, K1–K9,
  D1–D9, S1–S8, C10–C12, QS, C14, QA, QT), its result object, the codes
  `E_REQUEST_ARGS`, `E_AGREEMENT`, `E_AGREEMENT_UNCONFIRMED`,
  `E_REQUEST_NOT_YET_VALID` and `E_REQUEST_EXPIRED`, and the obligations of
  servers. Resource delegations are defined in RFC-0003 (§4.1, §7.8).
