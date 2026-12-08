# ADR-0005 — Delegated consent and verifiable revocation (M2)

- Status: Proposed (specified in RFC-0003 and RFC-0004 `warded/0.2`; participant-audience rule decided 2026-12-08, other points awaiting maintainer decision)
- License of this document: CC-BY-4.0
- Handoff §18 questions addressed: 5 (capability representation), 12 (offline verification and revocation freshness). Question 11 (key compromise) is explicitly deferred to M2b.

## Context

M2 must let an agent consent to an agreement on behalf of a participant
(MVP step 1: Agent A acts for Alice), and let the participant revoke that
authority so that a verifier can see the revocation (MVP steps 12–13,
principle 3.4, NEG-005, NEG-010). Constraints inherited from M1:

- verification is offline and deterministic: bundle bytes plus a caller
  supplied time `at`, no clock, no network, no registry;
- Go and TypeScript implementations, no dependencies beyond the standard
  library, must agree byte for byte on identifiers and on the first error;
- INVALID depends only on the bundle and is permanent; anything not
  understood fails closed (never VALID);
- canonical JSON (`warded-jcs-v1`), Ed25519 strict profile, `did:key`
  identities, domain-separated hashes and signatures (ADR-0003, ADR-0004).

## Alternatives considered

| Option | Summary | Why not adopted (as wire format) |
|---|---|---|
| **UCAN 1.0** | Capability tokens (DAG-CBOR envelopes, varsig), `iss`/`aud`/`sub`/`cmd`/`pol`/`nbf`/`exp`, proofs by CID, revocation records | Different canonical encoding (DAG-CBOR, CIDs) and signature envelope from M1; policy language (`pol`) larger than M2 needs and would have to be pinned for cross-language determinism; `sub` and invocation semantics not needed for consent. Conceptually close; see mapping below. |
| **Biscuit** | Datalog-based attenuable tokens, offline attenuation by appending blocks | Requires a Datalog engine whose evaluation would have to be specified to the byte for two independent implementations; revocation by revocation ids still needs an external freshness model; Protobuf encoding foreign to M1. |
| **ZCAP-LD** | Linked Data capabilities with `parentCapability`, `invocationTarget`, caveats | Depends on JSON-LD processing and Data Integrity proofs (RDF canonicalization), which reintroduce the canonicalization surface ADR-0003 removed; revocation left to the application. |
| **W3C VC + Bitstring Status List** | Delegation as a Verifiable Credential; revocation as a bit in a published compressed bitstring | Status lists are fetched from a URL (network, hosting party), are global (privacy: one list for all relying parties) and carry no per-credential positive freshness; VC data model and proof suites add a large dependency surface. |
| **Positive-only status** | Statuses list only `active` ids; revocation = no longer listed | Revocation takes effect only after `max_age`; there is no explicit, immediate revocation statement, which the maintainer requires (principle 3.4 "revocation must be verifiable"). Kept as the freshness half of the chosen design. |
| **Negative-only status** (M2 brief draft) | Statuses list only `revoked` ids; a recent status not listing D means D is active | Fails open on issuer errors: a status that forgets a revoked id (pruning, second device, restored backup) silently un-revokes it. |
| **Cumulative statuses** | Each status must list every revoked id ever | Not checkable by a verifier; fails open exactly like negative-only when the requirement is broken. |
| **Sequence-numbered status lists** | Statuses carry a counter; the highest wins | An offline verifier cannot know the highest counter that exists; withholding newer statuses is undetectable; adds ordering logic for no protection gain. |
| **As-of-`at` revocation** | A revocation counts only if its `issued_at <= at`; revocation is an INDETERMINATE note | Makes INVALID depend on `at` (or makes revocation a "more evidence may fix" note, contradicting the semantics of revocation); gives no real protection because `issued_at` is a declaration the principal can backdate. |
| **Chosen: warded-jcs delegation and status objects** | RFC-0003 | — |

## Decision (as specified in RFC-0003 / RFC-0004 `warded/0.2`)

1. **Objects.** A delegation is a closed `warded.delegation` JSON object
   signed by its issuer over `M("warded/v1/delegation", payload)`; its id is
   `hashref("warded/v1/delegation-id", payload)`. A revocation status is a
   closed `warded.revocation-status` object with `issued_at`, `active` and
   `revoked` lists, signed over `M("warded/v1/revocation-status", payload)`,
   id `hashref("warded/v1/revocation-status-id", payload)`. Same encoding,
   canonicalization and signature profile as M1.
2. **Chain.** Each link names its single `parent` by id; a consent names
   only its leaf (`authority`). Root issuer = participant; leaf audience =
   consent signer; at most 8 links; no actor-based cycle checks.
3. **Caveats.** `actions` (exact strings; only `agreement.consent` has
   meaning), `roles` (required), optional `agreements` (matched against
   `agreement_id`, so every version), `counterparties`, `commitments:"none"`;
   `delegate` depth 0–7 strictly decreasing; nested validity windows.
   Attenuation is checked on every pair, scope on the leaf. Fixed rule: no
   link audience may be a participant of the agreement.
4. **Revocation.** Union: a link is revoked if any usable status from that
   link's issuer lists it in `revoked`, whatever `issued_at` and `at`.
   Revocation is INVALID (`E_REVOKED`) and retroactive.
5. **Freshness.** Positive: a `check=status` link counts at `at` only if a
   usable status from its issuer lists it in `active` with
   `at - max_age <= issued_at <= at` (`max_age` 60 s – 1 year). Otherwise
   INDETERMINATE (`E_REVOCATION_STALE`).
6. **Links without freshness evidence are short.** `check=none` links
   require a window of at most 86400 s. They can still be revoked (C14
   applies to every link), but only a revoking status present in the bundle
   has effect; nothing bounds a withheld revocation except the window.
7. **Determinism.** Only C15 and R4 read `at`; each chain check group has one
   code; integer `secs()` arithmetic (no platform date library).
8. **Result.** `key_revocation: "unsupported"` always; `delegation_revocation`
   (`none` / `fresh` / `unchecked`); `authority` entries with chain ids and
   the `issued_at` used per link.
9. **Spec bump.** Everything moves to `warded/0.2`; `warded/0.1` bundles
   halt with `E_UNSUPPORTED_SPEC`. The protocol is pre-release.
10. **Acceptance with notes (R4 and the result table).** The consolidated M2
   decisions kept R1–R4 unchanged from `warded/0.1`. Review found that this
   left the specification non-deterministic: under `warded/0.1` every note
   that let R3 run also left a consent missing, but under `warded/0.2` a note
   from D6 or S5 (a delegation or status with an unsupported `alg`, used by
   no counted consent or merely able to revoke a counted link) can coexist
   with every consent counted. R3/R4 then said `state = ACCEPTED` and
   `window` set, while the RFC-0004 §9.3 table said `PROPOSED` and `null`.
   Resolved: R4 computes `window` only when no reason has been noted;
   in an INDETERMINATE result `state` is whatever R3 computed (`ACCEPTED`
   or `PROPOSED`), `missing_consents` is the R2 list (possibly `[]`) and
   `window` is always `null`. Required vectors fix the expected objects.

## Trade-offs

- **Pro:** no new encoding, canonicalization or signature surface; every
  rule is a small closed-set or subset check that two implementations can
  agree on exactly; a forgotten `active` id fails closed (stale, never
  un-revoked); a forgotten revocation (an issuer device that does not know
  of it) does not, which is why RFC-0003 §5.3 requires issuers to persist
  and synchronize revocations before signing any status; immediate effect when the revoking status is in the
  bundle, bounded effect (`max_age`) when it is withheld; narrow per-relying
  party statuses are allowed, which helps privacy and keeps the 256-id cap
  harmless.
- **Con:** not wire-compatible with UCAN, Biscuit, ZCAP-LD or VC
  ecosystems; the caveat language is deliberately tiny and will need a
  spec bump to grow (resource capabilities are not part of it, see
  ADR-0006); delegated consents are
  retroactively revocable and time-bounded, hence weaker than self-signed
  consents until time evidence exists; issuers must produce statuses
  regularly (every `max_age`) for `check=status` links to stay usable;
  compromise of a principal key is not addressed.

## Conceptual mapping to UCAN 1.0

Conceptual alignment only; **no wire compatibility is claimed**.

| Warded delegation | UCAN 1.0 delegation |
|---|---|
| `issuer` | `iss` |
| `audience` | `aud` |
| `actions` | `cmd` (one command per UCAN; Warded allows a set, compared exactly, no command hierarchy) |
| `roles`, `agreements`, `counterparties`, `commitments` | `pol` (policy predicates), restricted to fixed set-membership checks |
| `parent` | `prf` (proof chain). In UCAN 1.0 the chain is listed by CID in the invocation's `prf`; in Warded each link names its single parent by content hash and the consent names only the leaf |
| `validity.not_before` / `validity.not_after` | `nbf` / `exp` |
| `nonce` | `nonce` |
| `delegate` | no direct equivalent (UCAN has no depth limit field) |
| revocation status `revoked` | UCAN revocation records (by CID) |
| revocation status `active` + `max_age` | no direct equivalent |
| participant (root issuer) | `sub` (implicit: Warded has no `subject` member in `warded/0.2`) |

## Maintainer decisions

- **2026-12-08 — Participant-audience rule: kept.** RFC-0003 §7.7 forbids
  any link audience from being a participant of the agreement (C13,
  `E_SCOPE`); no `allow_self` flag is added. Consequence for the MVP:
  `AGR-001` has Alice, Agent A and Bob as participants, so Agent A cannot
  consent *for Alice* in `AGR-001` (it consents for itself, and Alice signs
  herself, or a delegate that is not a party consents for her); Agent A can
  still consent for Alice in agreements to which it is not a party. A
  participant that signs another participant's consent through a delegation
  passes C6 and fails `E_SCOPE` at C13, not `E_SIGNER_MISMATCH` (vectors
  `dlg-self-dealing-*`). Revisiting this (for instance with an `allow_self`
  flag) requires a new `spec` value.

## Open for maintainer decision

1. **Retroactive revocation.** Revoking a link un-establishes every consent
   made through it, including consents given before the revocation (RFC-0003
   §11.2–§11.3). Alternatives (time evidence, countersigned consent receipts,
   handoff Q11/Q12) are not designed yet.
2. **24-hour `check=none` cap.** Chosen so that every authority either
   expires quickly or depends on recent positive statuses (a `check=none`
   link can be revoked, but a withheld revocation is bounded only by its
   window). Confirm the value, or require `check=status`
   everywhere.
3. **Self-dealing through keys that are not parties.** The
   participant-audience rule (decided above) only stops the same key from
   being a party and a delegate. Two cases remain VALID (RFC-0003 §7.7, §12):
   *dual agency*, where one non-party delegate holds delegations from
   several participants of the same agreement and consents for each; and a
   *self-made counterparty*, where a delegate with no `counterparties`
   caveat writes an agreement whose counterparty is a key it controls and
   signs for both sides. Neither is a false VALID with respect to the
   grants (each principal's delegation allowed it), so `warded/0.2` only
   documents it, and advises principals to restrict `counterparties` and
   `agreements` on every root. Options for the maintainer, each requiring a
   spec value change:
   - (a) a deterministic bundle-level rule: no key may be an audience in the
     chains of two counted consents of different participants (dual
     agency, `E_SCOPE`); this needs a cross-consent check after C15 and a
     defined order for its error;
   - (b) require at least one of `agreements` or `counterparties` on every
     root, so that no delegation is open-ended (closes the self-made
     counterparty case for `counterparties`, and for `agreements` as long as
     the principal reads the agreement before listing its id; note that
     `agreements` covers every version, including M3 amendments);
   - (c) keep the `warded/0.2` behaviour (documentation only).
4. **Deferred items**, each needing a later spec value:
   - ancestor revocation (an issuer revoking links below its own) and a
     `subject` member naming the original principal;
   - scoping by `version_id` (or a `versions` caveat) instead of
     `agreement_id`, which today covers every version of an agreement;
   - a standalone authority check and result object for consent authority,
     reusing VerifyChain (resource caveats are no longer planned here:
     ADR-0006 assigns resource capabilities to an existing system);
   - identity key revocation, rotation and recovery (M2b);
   - reporting delegated consents that were not counted in the result
     object (rejected for M2: `error` and `missing_consents` already show
     what is missing);
   - a verified check that `signed_at` lies within every link window
     (rejected for M2: it only catches delegates that do not backdate, and
     suggests that time is verified when it is not).

## Consequences

- `protocol/` gains an `authority/` package (builders for delegations and
  revocation statuses, `delegation_id` / `status_id`, their signatures); the
  existing `verifier/` package implements D1–D8 and S1–S7 (`schema.go`) and
  VerifyChain C10–C15 (`chain.go`). The TypeScript verifier does the same
  independently.
- All M1 test vectors are regenerated under `warded/0.2`, with the new result
  fields; new vectors cover every M2 rule (`testvectors/README.md`).
- Revisiting any decision above after release requires a new `spec` value.
