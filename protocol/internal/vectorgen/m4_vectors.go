// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"fmt"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// dvconsent is a delegated consent of participant in role to agreement
// version agr (whose lineage fixes its agreement_id), signed by signer
// under the chain whose leaf is leafID.
func (g *gen) dvconsent(agr canonical.Value, lineage []canonical.Value, participant, role, signer, leafID string) canonical.Value {
	c := agreement.NewVersionConsent(agr, lineage, g.did(participant), role, g.actors[signer].signedAt)
	c.Authority = leafID
	return agreement.Sign(c.Value(), g.actors[signer].sk)
}

// m4Vectors returns the M4 agreement vectors (testvectors/README.md,
// "Required coverage for M4": amendments, lineage errors, new members,
// delegated consent). Every expected result is written by hand from
// RFC-0004 §4–§10 and RFC-0003 §7.3; only identifiers are computed.
// They are appended after every earlier vector, so that the numbering of
// the M1–M3 vectors is unchanged. Like m2Vectors, it returns apart the
// vectors added by warded/0.6 (the warded/0.5 variants) and by
// warded/0.7 (the warded/0.6 variants), appended after every earlier
// vector.
func (g *gen) m4Vectors() ([]agrVector, []agrVector, []agrVector) {
	var vs []agrVector
	add := func(name, category, desc string, inv []string, bundle []byte, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, invariants: inv, at: verifyAt, bundle: bundle, exp: exp})
	}
	inv := func(ids ...string) []string { return ids }
	alice, bob, agentA, agentB, charlie, mallory := g.did("alice"), g.did("bob"), g.did("agent-a"), g.did("agent-b"), g.did("charlie"), g.did("mallory")
	L := func(ls ...canonical.Value) []canonical.Value { return ls }

	// V1: the reference two-party agreement, built by the same function as
	// valid-two-party, so that its own bundle is that vector's bundle.
	v1a := g.twoParty()
	v1 := v1a.Value()
	v1ID := agreement.VersionID(v1)
	v1Bundle := agreement.Bundle(v1, g.consent(v1, "alice", "resource-owner"), g.consent(v1, "bob", "counterparty"))
	mvpID := agreement.VersionID(g.mvp().Value())
	mvpAgr := g.mvp().Value()

	// V1b: version 2 of V1 (Bob's commitment narrowed); V1c: version 3.
	v1bA := nextVersion(v1a, "two-party v2", "2026-12-08T11:00:00Z")
	v1bA.Commitments[0].Text = "Bob answers scheduling requests within 1 business day."
	v1b := v1bA.Value()
	v1bID := agreement.VersionID(v1b)
	v1cA := nextVersion(v1bA, "two-party v3", "2026-12-08T11:30:00Z")
	v1cA.Intent = "Alice and Bob coordinate meeting slots and share free/busy information."
	v1c := v1cA.Value()
	v1cID := agreement.VersionID(v1c)

	// full builds the bundle of agr with every participant's consent
	// (agreement_id fixed by the lineage given) and, unless lineage is nil,
	// the lineage member.
	full := func(agr canonical.Value, lineage []canonical.Value) []byte {
		if lineage == nil {
			return pretty(agreement.Bundle(agr, g.allVConsents(agr, nil)...))
		}
		return pretty(g.fullVersionBundle(agr, lineage))
	}
	// ver2Of returns a version 2 of V1b's content whose base is vid(base).
	ver2Of := func(base canonical.Value, mod func(*agreement.Agreement)) canonical.Value {
		a := v1bA
		a.Base = agreement.VersionID(base)
		a.Participants = append([]agreement.Participant{}, v1bA.Participants...)
		a.Commitments = append([]agreement.Commitment{}, v1bA.Commitments...)
		if mod != nil {
			mod(&a)
		}
		return a.Value()
	}
	valid := func(vid string, lineage ...string) expected {
		return lineageOf(expValid(vid, "WITHIN_VALIDITY"), lineage...)
	}

	// ------------------------------------------------------------------
	// Amendments (RFC-0004 §10.2, A7)
	// ------------------------------------------------------------------
	add("amend-v1-own-bundle", "valid",
		"RFC-0004 §10.2, AN-006, NEG-006: V1, the version 1 of every amendment vector below (the two-party agreement, built once), verified alone with its own consents is VALID with lineage []; its bundle is byte-identical to valid-two-party, whether or not V1b exists.",
		inv("AN-006", "NEG-006"), pretty(v1Bundle), expValid(v1ID, "WITHIN_VALIDITY"))
	add("amend-version-2", "valid",
		"RFC-0004 §5, §10.2, A7: V1b, version 2 of V1 (base vid(V1), Bob's commitment narrowed, a fresh nonce), with lineage [V1] and both consents carrying agreement_id V1. VALID; agreement_id = V1, version_id = vid(V1b), lineage [V1].",
		inv("AN-004", "AN-006", "NEG-006"), full(v1b, L(v1)), valid(v1bID, v1ID))
	add("amend-version-3", "valid",
		"RFC-0004 §5, A7: V1c, version 3 (base vid(V1b)), with lineage [V1, V1b]. VALID; agreement_id = V1, lineage of two ids in ascending version order.",
		inv("AN-004", "AN-006"), full(v1c, L(v1, v1b)), valid(v1cID, v1ID, v1bID))
	rolesChanged := ver2Of(v1, func(a *agreement.Agreement) {
		a.Nonce = nonce("version two-party v2 roles")
		a.Participants = []agreement.Participant{{Actor: alice, Role: "owner"}, {Actor: bob, Role: "requester"}}
		a.Commitments = []agreement.Commitment{{ID: "share-1", By: alice, Text: "Alice shares her free/busy information daily."}}
	})
	add("amend-roles-commitments-changed", "valid",
		"RFC-0004 A7.4, §10.2: a version 2 of V1 whose roles (owner, requester) and commitments (a new commitment by Alice, Bob's removed) changed; participants may change role, only removal of an actor is forbidden. VALID.",
		inv("AN-004"), full(rolesChanged, L(v1)), valid(agreement.VersionID(rolesChanged), v1ID))
	added := ver2Of(v1, func(a *agreement.Agreement) {
		a.Nonce = nonce("version two-party v2 charlie")
		a.Participants = append(a.Participants, agreement.Participant{Actor: charlie, Role: "participant"})
	})
	add("amend-participant-added", "valid",
		"RFC-0004 A7.4, §10.2: a version 2 of V1 that adds Charlie as a participant; consents of Alice, Bob and Charlie. VALID.",
		inv("AN-004"), full(added, L(v1)), valid(agreement.VersionID(added), v1ID))
	v1bAlice := g.vconsent(v1b, L(v1), "alice", "resource-owner")
	add("amend-consent-agreement-id-is-version-id", "adversarial",
		"RFC-0004 C2, §5: in V1b's bundle (lineage [V1]), Bob's consent carries agreement_id = vid(V1b), its version_id, instead of V1 (E_WRONG_AGREEMENT).",
		inv("NEG-009", "AN-006"), pretty(versionBundle(v1b, L(v1), v1bAlice, g.consent(v1b, "bob", "counterparty"))), expInvalid("E_WRONG_AGREEMENT"))
	add("amend-consent-to-v1-in-v1b-bundle", "adversarial",
		"RFC-0004 C2, §10.2: Bob's valid consent to V1 (agreement_id and version_id V1) is placed in V1b's bundle; a consent to one version never counts for another (E_WRONG_AGREEMENT).",
		inv("NEG-006", "NEG-009"), pretty(versionBundle(v1b, L(v1), v1bAlice, g.consent(v1, "bob", "counterparty"))), expInvalid("E_WRONG_AGREEMENT"))

	// ------------------------------------------------------------------
	// Lineage errors (A1, A7)
	// ------------------------------------------------------------------
	add("lineage-on-version-1", "invalid",
		"RFC-0004 A7.1: V1's bundle with lineage [the MVP agreement]: any element in the lineage of a version 1 (|L| > n - 1) is E_LINEAGE.",
		inv(), pretty(agreement.WithLineage(v1Bundle, L(mvpAgr))), expInvalid("E_LINEAGE"))
	add("lineage-one-element-too-many", "invalid",
		"RFC-0004 A7.1: V1b with lineage [V1, the MVP agreement] (two elements for a version 2) is E_LINEAGE before any element is examined.",
		inv(), full(v1b, L(v1, mvpAgr)), expInvalid("E_LINEAGE"))
	add("lineage-one-element-missing", "indeterminate",
		"RFC-0004 A7.1, §9.3: V1c (version 3) with lineage [V1] only (|L| = 1 < 2) halts with E_LINEAGE_MISSING: version_id set, agreement_id, lineage, depends_on, delegation_revocation and authority null.",
		inv(), pretty(versionBundle(v1c, L(v1), g.allVConsents(v1c, L(v1, v1b))...)), expLineageMissing(v1cID))
	wrongBase := ver2Of(mvpAgr, nil)
	add("lineage-wrong-base", "invalid",
		"RFC-0004 A7.3: a version 2 whose base is the version_id of another version 1 (the MVP agreement), with lineage [V1]: agreement.base differs from vid(L[0]) (E_LINEAGE).",
		inv("NEG-006"), full(wrongBase, L(v1)), expInvalid("E_LINEAGE"))
	add("lineage-wrong-order", "invalid",
		"RFC-0004 A7.2, §7: V1c with lineage [V1b, V1] (descending versions): L[0] passes A1–A5 but its version is 2, not 1 (E_LINEAGE).",
		inv(), full(v1c, L(v1b, v1)), expInvalid("E_LINEAGE"))
	wrongVersion := set(set(v1, "version", canonical.Int(2)), "base", S(fillerID("wrong-version base")))
	add("lineage-element-wrong-version", "invalid",
		"RFC-0004 A7.2: a version 2 whose only lineage element is V1 relabelled version 2 (with a base, so it passes A1–A5); L[0].version is not 1 (E_LINEAGE). The version 2's base is vid of that element.",
		inv(), full(ver2Of(wrongVersion, nil), L(wrongVersion)), expInvalid("E_LINEAGE"))
	brokenMid := ver2Of(mvpAgr, nil)
	brokenTop := nextVersion(v1bA, "two-party v3 broken", "2026-12-08T11:30:00Z")
	brokenTop.Base = agreement.VersionID(brokenMid)
	add("lineage-broken-link", "invalid",
		"RFC-0004 A7.3: a version 3 with lineage [V1, M] where M is a version 2 whose base is the MVP agreement's version_id, not vid(V1) (L[1].base != vid(L[0])); the version 3's own base is vid(M) (E_LINEAGE).",
		inv(), full(brokenTop.Value(), L(v1, brokenMid)), expInvalid("E_LINEAGE"))
	elem := func(name, desc string, l0 canonical.Value, code string) {
		add(name, "invalid", desc, inv(), full(ver2Of(l0, nil), L(l0)), expInvalid(code))
	}
	elem("lineage-element-unknown-member", "RFC-0004 A7.2, A1: the only lineage element is V1 with an unknown member extensions; the version 2's base is vid of that element (E_SCHEMA).",
		set(v1, "extensions", canonical.Object()), "E_SCHEMA")
	elem("lineage-element-spec-0-4", `RFC-0004 A7.2, A1, §14.3: the only lineage element is V1 with spec "warded/0.4" (a warded/0.4 agreement cannot be named in a lineage, ADR-0008 D4) (E_SCHEMA).`,
		set(v1, "spec", S("warded/0.4")), "E_SCHEMA")
	rejectedDID := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	elem("lineage-element-key-rejected", fmt.Sprintf("RFC-0004 A7.2, A3: the only lineage element is V1 with Alice's key replaced by %s (RFC-0006 §6.5 entry 1) (E_KEY).", identity.RejectedEncodings[0]),
		set(v1, "participants.0.actor", S(rejectedDID)), "E_KEY")
	elem("lineage-element-duplicate-participant", "RFC-0004 A7.2, A2: the only lineage element lists Alice twice (E_DUPLICATE_PARTICIPANT).",
		set(v1, "participants", canonical.Array(
			canonical.Object(canonical.M("actor", S(alice)), canonical.M("role", S("resource-owner"))),
			canonical.Object(canonical.M("actor", S(bob)), canonical.M("role", S("counterparty"))),
			canonical.Object(canonical.M("actor", S(alice)), canonical.M("role", S("agent"))))), "E_DUPLICATE_PARTICIPANT")
	elem("lineage-element-unknown-commitment-author", "RFC-0004 A7.2, A4: the only lineage element has a commitment by Mallory, not one of its participants (E_UNKNOWN_PARTICIPANT).",
		set(v1, "commitments.0.by", S(mallory)), "E_UNKNOWN_PARTICIPANT")
	elem("lineage-element-validity", "RFC-0004 A7.2, A5: the only lineage element has not_before = not_after (E_VALIDITY).",
		set(v1, "validity.not_after", S(notBefore)), "E_VALIDITY")
	dropBob := func(a *agreement.Agreement) {
		a.Participants = []agreement.Participant{{Actor: alice, Role: "resource-owner"}, {Actor: charlie, Role: "participant"}}
		a.Commitments = []agreement.Commitment{}
	}
	dropped := ver2Of(v1, func(a *agreement.Agreement) { a.Nonce = nonce("version two-party v2 drop bob"); dropBob(a) })
	add("lineage-participant-dropped", "invalid",
		"RFC-0004 A7.4, §10.2: a version 2 of V1 whose participants are Alice and Charlie: Bob, a participant of V1, is absent (E_PARTICIPANT_DROPPED).",
		inv("AN-004", "NEG-002"), full(dropped, L(v1)), expInvalid("E_PARTICIPANT_DROPPED"))
	top3 := nextVersion(v1bA, "two-party v3 after drop", "2026-12-08T11:30:00Z")
	top3.Base = agreement.VersionID(dropped)
	top3.Participants = append(top3.Participants, agreement.Participant{Actor: charlie, Role: "participant"})
	add("lineage-participant-dropped-between-elements", "invalid",
		"RFC-0004 A7.4: a version 3 (Alice, Bob, Charlie) with lineage [V1, D], where D is a version 2 of V1 without Bob: Bob is dropped between L[0] and L[1], although the version 3 lists him again (E_PARTICIPANT_DROPPED).",
		inv("AN-004"), full(top3.Value(), L(v1, dropped)), expInvalid("E_PARTICIPANT_DROPPED"))
	a1 := func(name, desc string, bundle []byte) {
		add(name, "invalid", desc+" (E_SCHEMA).", inv(), bundle, expInvalid("E_SCHEMA"))
	}
	a1("schema-base-on-version-1", "RFC-0004 A1, §4: a version 1 (V1) with a base member (base is forbidden when version is 1)",
		full(set(v1, "base", S(mvpID)), nil))
	a1("schema-version-2-without-base", "RFC-0004 A1, §4, §14.3: V1 relabelled version 2 without a base, with lineage [V1] (base is required when version >= 2)",
		full(set(v1, "version", canonical.Int(2)), L(v1)))
	a1("schema-version-33", "RFC-0004 A1, §4: version 33 with a base (versions are 1 to 32)",
		full(set(set(v1, "version", canonical.Int(33)), "base", S(v1ID)), nil))
	many := make([]canonical.Value, agreement.MaxLineage+1)
	for i := range many {
		many[i] = v1
	}
	a1("schema-lineage-32-elements", "RFC-0004 B2, §7: V1b's bundle with a lineage of 32 elements (at most 31)",
		pretty(agreement.WithLineage(g.fullVersionBundle(v1b, L(v1)), many)))
	a1("schema-lineage-not-array", "RFC-0004 B2, §7: V1b's bundle whose lineage is V1 itself (an object, not an array)",
		pretty(set(g.fullVersionBundle(v1b, L(v1)), "lineage", v1)))
	add("order-validity-before-lineage", "invalid",
		"RFC-0004 §8.1, A5 precedes A7: a version 2 of V1 with not_before > not_after and lineage [the MVP agreement] (a wrong base) is E_VALIDITY.",
		inv(), full(set(set(v1b, "validity.not_before", S(notAfter)), "validity.not_after", S(notBefore)), L(mvpAgr)), expInvalid("E_VALIDITY"))
	add("order-lineage-schema-before-link", "invalid",
		"RFC-0004 A7.2 precedes A7.3: V1b (base vid(V1)) with lineage [V1 plus an unknown member]: the element fails A1 (E_SCHEMA) before the base comparison would fail (E_LINEAGE).",
		inv(), full(v1b, L(set(v1, "extensions", canonical.Object()))), expInvalid("E_SCHEMA"))
	droppedSelf := ver2Of(v1, func(a *agreement.Agreement) {
		a.Nonce = nonce("version two-party v2 drop bob self")
		dropBob(a)
		a.DependsOn = []agreement.Dependency{{Agreement: v1ID}}
	})
	add("order-dropped-before-dependency", "invalid",
		"RFC-0004 A7.4 precedes A7.5: a version 2 of V1 without Bob whose depends_on names its own agreement_id V1 is E_PARTICIPANT_DROPPED, not E_DEPENDENCY.",
		inv(), full(droppedSelf, L(v1)), expInvalid("E_PARTICIPANT_DROPPED"))

	// ------------------------------------------------------------------
	// New members: depends_on, resolves, origin (A1, A7.5, §10.1–§10.4)
	// ------------------------------------------------------------------
	withMember := func(agr canonical.Value, label string, member string, x canonical.Value) canonical.Value {
		return set(set(agr, "nonce", S(identity.EncodeB64URL(nonce(label)))), member, x)
	}
	dep := func(agreementID, version string) canonical.Value {
		o := canonical.Object(canonical.M("agreement", S(agreementID)))
		if version != "" {
			o.Set("version", S(version))
		}
		return o
	}
	depVals := func(ids []string) canonical.Value {
		out := make([]canonical.Value, len(ids))
		for i, id := range ids {
			out[i] = dep(id, "")
		}
		return canonical.Array(out...)
	}
	depEntries := func(ids []string) []depEntry {
		out := make([]depEntry, len(ids))
		for i, id := range ids {
			out[i] = depEntry{Agreement: id}
		}
		return out
	}
	depAgr := func(label string, x canonical.Value) canonical.Value {
		return withMember(v1, "depends_on "+label, "depends_on", x)
	}
	unpinned := depAgr("unpinned", canonical.Array(dep(mvpID, "")))
	add("depends-on-unpinned", "valid",
		"RFC-0004 §10.3, §9.3: a version 1 whose depends_on has one unpinned entry (the MVP agreement's agreement_id). VALID; depends_on echoed exactly, dependency_check unsupported.",
		inv("AN-002"), full(unpinned, nil), withDeps(expValid(agreement.VersionID(unpinned), "WITHIN_VALIDITY"), depEntry{Agreement: mvpID}))
	target, pin := fillerID("dependency target"), fillerID("dependency target version")
	pinned := depAgr("pinned", canonical.Array(dep(target, pin)))
	add("depends-on-pinned", "valid",
		"RFC-0004 §10.3: one entry pinning a version (agreement and version are filler hashrefs; a pin is never resolved or checked against its agreement). VALID; depends_on echoed exactly with its version.",
		inv("AN-002"), full(pinned, nil), withDeps(expValid(agreement.VersionID(pinned), "WITHIN_VALIDITY"), depEntry{Agreement: target, Version: pin}))
	deps17 := sortedIDs(fillers("dependency", agreement.MaxDependsOn+1))
	d16 := depAgr("16", depVals(deps17[:16]))
	add("depends-on-16-entries", "valid",
		"RFC-0004 §4: depends_on with 16 entries (the maximum), strictly ascending. VALID; all 16 echoed.",
		inv("AN-002"), full(d16, nil), withDeps(expValid(agreement.VersionID(d16), "WITHIN_VALIDITY"), depEntries(deps17[:16])...))
	a1("schema-depends-on-17-entries", "RFC-0004 A1, §4: depends_on with 17 entries (1–16)", full(depAgr("17", depVals(deps17)), nil))
	a1("schema-depends-on-unsorted", "RFC-0004 A1, §4: depends_on with two entries in descending order of agreement",
		full(depAgr("unsorted", canonical.Array(dep(deps17[1], ""), dep(deps17[0], ""))), nil))
	a1("schema-depends-on-duplicate", "RFC-0004 A1, §4: depends_on with two entries for the same agreement (one unpinned, one pinned): not strictly ascending",
		full(depAgr("duplicate", canonical.Array(dep(deps17[0], ""), dep(deps17[0], pin))), nil))
	a1("schema-depends-on-unknown-member", "RFC-0004 A1, §4: a depends_on entry with an unknown member note (closed objects)",
		full(depAgr("unknown member", canonical.Array(set(dep(deps17[0], ""), "note", S("x")))), nil))
	a1("schema-depends-on-empty", "RFC-0004 A1, §4: depends_on is [] (1–16 entries when present)",
		full(depAgr("empty", canonical.Array()), nil))
	selfDep := ver2Of(v1, func(a *agreement.Agreement) {
		a.Nonce = nonce("version two-party v2 self dependency")
		a.DependsOn = []agreement.Dependency{{Agreement: v1ID}}
	})
	add("dependency-on-own-agreement", "invalid",
		"RFC-0004 A7.5, §10.3: a version 2 of V1 (lineage [V1]) whose depends_on names its own agreement_id V1 (E_DEPENDENCY).",
		inv("AN-002"), full(selfDep, L(v1)), expInvalid("E_DEPENDENCY"))
	lineagePin := ver2Of(v1, func(a *agreement.Agreement) {
		a.Nonce = nonce("version two-party v2 lineage pin")
		a.DependsOn = []agreement.Dependency{{Agreement: mvpID, Version: v1ID}}
	})
	add("dependency-pins-own-lineage", "invalid",
		"RFC-0004 A7.5, §10.3: a version 2 of V1 whose depends_on entry names another agreement (the MVP agreement) but pins version V1, an element of its own lineage_ids (E_DEPENDENCY, whatever the entry's agreement says).",
		inv("AN-002"), full(lineagePin, L(v1)), expInvalid("E_DEPENDENCY"))

	key := sortedIDs([]string{fillerID("conflicting version a"), fillerID("conflicting version b")})
	instrument := fillerID("resolution instrument")
	res := func(versions []string, outcome string, instruments []string) canonical.Value {
		o := canonical.Object(canonical.M("versions", strVals(versions)), canonical.M("outcome", S(outcome)))
		if instruments != nil {
			o.Set("instruments", strVals(instruments))
		}
		return o
	}
	resAgr := func(label string, x canonical.Value) canonical.Value {
		return withMember(v1, "resolves "+label, "resolves", x)
	}
	resValid := func(name, desc string, agr canonical.Value) {
		add(name, "valid", desc, inv("AN-005"), full(agr, nil), expValid(agreement.VersionID(agr), "WITHIN_VALIDITY"))
	}
	resValid("resolves-without-instruments", "RFC-0004 §4, §10.4: a version 1 carrying resolves {versions: two filler version_ids, outcome exception} without instruments. VALID (only the syntax is checked; the conflict is never evaluated).",
		resAgr("no instruments", res(key, agreement.OutcomeException, nil)))
	resValid("resolves-with-instruments", "RFC-0004 §4, §10.4: resolves with outcome amendment and instruments [one filler version_id]. VALID.",
		resAgr("instruments", res(key, agreement.OutcomeAmendment, []string{instrument})))
	a1("schema-resolves-outcome-unknown", `RFC-0004 A1, §4: resolves.outcome "waiver" (not one of the five values)`,
		full(resAgr("waiver", res(key, "waiver", nil)), nil))
	a1("schema-resolves-versions-unsorted", "RFC-0004 A1, §4: resolves.versions in descending order",
		full(resAgr("unsorted", res([]string{key[1], key[0]}, agreement.OutcomeException, nil)), nil))
	a1("schema-resolves-single-version", "RFC-0004 A1, §4: resolves.versions with one version_id (2–16)",
		full(resAgr("single", res(key[:1], agreement.OutcomeException, nil)), nil))
	a1("schema-resolves-17-versions", "RFC-0004 A1, §4: resolves.versions with 17 version_ids (2–16)",
		full(resAgr("17", res(sortedIDs(fillers("conflicting version", agreement.MaxResolves+1)), agreement.OutcomeException, nil)), nil))
	instr := sortedIDs([]string{instrument, fillerID("resolution instrument 2")})
	a1("schema-resolves-instruments-unsorted", "RFC-0004 A1, §4: resolves.instruments in descending order",
		full(resAgr("instruments unsorted", res(key, agreement.OutcomeAmendment, []string{instr[1], instr[0]})), nil))
	a1("schema-resolves-unknown-member", "RFC-0004 A1, §4: resolves with an unknown member note (closed objects)",
		full(resAgr("unknown member", set(res(key, agreement.OutcomeException, nil), "note", S("x"))), nil))
	for _, o := range agreement.Outcomes {
		resValid("resolves-outcome-"+o, fmt.Sprintf("RFC-0004 §4, §10.4: resolves with outcome %q, a consented label (handoff Decision C). VALID.", o),
			resAgr("outcome "+o, res(key, o, nil)))
	}
	originVid := withMember(v1, "origin version id", "origin", canonical.Array(S(v1bID)))
	add("origin-version-id", "valid",
		"RFC-0004 §4, §10.1: origin lists a version_id (V1b's), for provenance only. VALID.",
		inv("AN-001"), full(originVid, nil), expValid(agreement.VersionID(originVid), "WITHIN_VALIDITY"))

	// The longest legal lineage: versions 1 to 32 of V1.
	chain := []agreement.Agreement{v1a}
	for k := 2; k <= agreement.MaxVersion; k++ {
		chain = append(chain, nextVersion(chain[len(chain)-1], fmt.Sprintf("two-party chain v%d", k), fmt.Sprintf("2026-12-08T11:%02d:00Z", k)))
	}
	var chainVals []canonical.Value
	var chainIDs []string
	for _, a := range chain {
		chainVals = append(chainVals, a.Value())
		chainIDs = append(chainIDs, agreement.VersionID(a.Value()))
	}
	v32 := chainVals[agreement.MaxVersion-1]
	add("lineage-longest-version-32", "valid",
		"RFC-0004 §4, §7, A7: version 32 of V1 with the 31 earlier versions in its lineage (the longest legal lineage, within 1 MiB). VALID; agreement_id = V1, lineage of 31 ids.",
		inv("AN-006"), full(v32, chainVals[:agreement.MaxVersion-1]), valid(chainIDs[agreement.MaxVersion-1], chainIDs[:agreement.MaxVersion-1]...))

	// The deepest legal bundle with a lineage: V1b, with Alice's consent
	// delegated (depth 5 through delegations and through lineage).
	deepD := g.dbase("alice", "agent-a", "m4 deepest")
	deepD.Agreements, deepD.Counterparties = []string{v1bID}, nil
	deepL := g.link(deepD)
	deepBundle := agreement.WithLineage(agreement.BundleWith(v1b,
		vals(g.dvconsent(v1b, L(v1), "alice", "resource-owner", "agent-a", deepL.id), g.vconsent(v1b, L(v1), "bob", "counterparty")),
		vals(deepL.env), vals(g.status("alice", stAt, []string{deepL.id}, nil))), L(v1))
	deepEntry := authEntry{Participant: alice, Signer: agentA, Chain: []string{deepL.id}, StatusTimes: times(stAt)}
	add("lineage-deepest-bundle", "valid",
		"RFC-0005 §7.3, RFC-0004 §7: the deepest legal bundle with a lineage (depth 5 through bundle, lineage, agreement, participants, participant, and through bundle, delegations, envelope, payload, validity): V1b with lineage [V1] and Alice's consent delegated to agent-a by a root scoped agreements [V1b] with a fresh status. VALID, one authority entry.",
		inv("NEG-003"), pretty(deepBundle), lineageOf(withAuth(expValid(v1bID, "WITHIN_VALIDITY"), "fresh", deepEntry), v1ID))

	// ------------------------------------------------------------------
	// Delegated consent (C13, RFC-0003 §7.3, ADR-0008 D2): Alice's consent
	// delegated to agent-a, Bob self-signed.
	// ------------------------------------------------------------------
	vresA := resAgr("delegated", res(key, agreement.OutcomeException, nil))
	vresID := agreement.VersionID(vresA)
	// oneLinkTo is the bundle of agr (lineage lin) whose Alice consent is
	// delegated by a one-link chain modified by mod, with a fresh status.
	oneLinkTo := func(agr canonical.Value, lin []canonical.Value, label string, mod func(*authority.Delegation)) (link, []byte) {
		d := g.dbase("alice", "agent-a", "m4 "+label)
		mod(&d)
		l := g.link(d)
		b := agreement.BundleWith(agr, vals(g.dvconsent(agr, lin, "alice", "resource-owner", "agent-a", l.id), g.vconsent(agr, lin, "bob", "counterparty")),
			vals(l.env), vals(g.status("alice", stAt, []string{l.id}, nil)))
		if lin != nil {
			b = agreement.WithLineage(b, lin)
		}
		return l, pretty(b)
	}
	scopedTo := func(ids ...string) func(*authority.Delegation) {
		return func(d *authority.Delegation) { d.Agreements, d.Counterparties = ids, nil }
	}
	counterpartiesOnly := func(*authority.Delegation) {}
	_, b := oneLinkTo(v1b, L(v1), "v1b scoped v1", scopedTo(v1ID))
	add("dlg-amendment-scoped-v1", "adversarial",
		"RFC-0003 §7.3, RFC-0004 C13, ADR-0008 D2: Alice's consent to V1b under a one-link chain scoped agreements [V1]: the caveat is matched against version_id, and vid(V1b) is not listed (E_SCOPE).",
		inv("NEG-005", "NEG-006"), b, expInvalid("E_SCOPE"))
	l, b := oneLinkTo(v1b, L(v1), "v1b scoped v1b", scopedTo(v1bID))
	add("dlg-amendment-scoped-v1b", "valid",
		"RFC-0003 §7.3, C13: Alice's consent to V1b under a one-link chain scoped agreements [V1b] with a fresh status counts. VALID, one authority entry.",
		inv("NEG-003", "NEG-005"), b, lineageOf(withAuth(expValid(v1bID, "WITHIN_VALIDITY"), "fresh",
			authEntry{Participant: alice, Signer: agentA, Chain: []string{l.id}, StatusTimes: times(stAt)}), v1ID))
	_, b = oneLinkTo(v1b, L(v1), "v1b counterparties", counterpartiesOnly)
	add("dlg-amendment-counterparties-only", "adversarial",
		"RFC-0003 §7.3, C13: Alice's consent to V1b (an agreement with base) under a one-link chain restricted by counterparties [bob] only: an amendment requires an agreements caveat on the root (E_SCOPE).",
		inv("NEG-005"), b, expInvalid("E_SCOPE"))
	_, b = oneLinkTo(vresA, nil, "vres counterparties", counterpartiesOnly)
	add("dlg-resolution-counterparties-only", "adversarial",
		"RFC-0003 §7.3, C13: Alice's consent to Vres (a version 1 carrying resolves) under a one-link chain restricted by counterparties [bob] only (E_SCOPE).",
		inv("NEG-005"), b, expInvalid("E_SCOPE"))
	l, b = oneLinkTo(vresA, nil, "vres scoped", scopedTo(vresID))
	add("dlg-resolution-scoped-vres", "valid",
		"RFC-0003 §7.3, C13: Alice's consent to Vres under a one-link chain scoped agreements [Vres] with a fresh status counts. VALID, one authority entry.",
		inv("NEG-003", "NEG-005"), b, withAuth(expValid(vresID, "WITHIN_VALIDITY"), "fresh",
			authEntry{Participant: alice, Signer: agentA, Chain: []string{l.id}, StatusTimes: times(stAt)}))

	// Re-delegation: root alice -> agent-a (delegate 1), child agent-a ->
	// agent-b, agent-b signing.
	twoLinkTo := func(agr canonical.Value, lin []canonical.Value, label string, modR, modL func(*authority.Delegation)) ([]link, []byte) {
		r := g.dbase("alice", "agent-a", "m4 "+label+" root")
		r.Delegate = 1
		c := g.dbase("agent-a", "agent-b", "m4 "+label+" child")
		modR(&r)
		modL(&c)
		ch := g.chain(r, c)
		bd := agreement.BundleWith(agr, vals(g.dvconsent(agr, lin, "alice", "resource-owner", "agent-b", ch[1].id), g.vconsent(agr, lin, "bob", "counterparty")),
			envs(ch), vals(g.status("alice", stAt, []string{ch[0].id}, nil), g.status("agent-a", stAt, []string{ch[1].id}, nil)))
		if lin != nil {
			bd = agreement.WithLineage(bd, lin)
		}
		return ch, pretty(bd)
	}
	addAgreements := func(ids ...string) func(*authority.Delegation) {
		return func(d *authority.Delegation) { d.Agreements = ids }
	}
	_, b = twoLinkTo(v1b, L(v1), "redelegation v1b", counterpartiesOnly, addAgreements(v1bID))
	add("dlg-amendment-redelegation-counterparties-root", "adversarial",
		"RFC-0003 §7.3 (root rule), C13: chain alice -> agent-a -> agent-b, both fresh; the root has counterparties [bob] only and delegate 1; the child keeps counterparties [bob] and adds agreements [V1b] (allowed by attenuation); agent-b signs Alice's consent to V1b. The root lacks an agreements caveat (E_SCOPE).",
		inv("NEG-003", "NEG-005"), b, expInvalid("E_SCOPE"))
	_, b = twoLinkTo(vresA, nil, "redelegation vres", counterpartiesOnly, addAgreements(vresID))
	add("dlg-resolution-redelegation-counterparties-root", "adversarial",
		"RFC-0003 §7.3 (root rule), C13: the same chain shape, the child listing agreements [Vres] for Vres, a version 1 carrying resolves; the root has counterparties only (E_SCOPE).",
		inv("NEG-003", "NEG-005"), b, expInvalid("E_SCOPE"))
	ch, b := twoLinkTo(vresA, nil, "redelegation vres scoped", scopedTo(vresID), scopedTo(vresID))
	add("dlg-resolution-redelegation-scoped-root", "valid",
		"RFC-0003 §7.3, C10–C15: chain alice -> agent-a -> agent-b, both scoped agreements [Vres] and fresh, the root with delegate 1; agent-b signs Alice's consent to Vres. VALID, a two-link chain in authority.",
		inv("NEG-003", "NEG-005"), b, withAuth(expValid(vresID, "WITHIN_VALIDITY"), "fresh",
			authEntry{Participant: alice, Signer: agentB, Chain: ids(ch), StatusTimes: times(stAt, stAt)}))

	// ------------------------------------------------------------------
	// Order inside A7 (RFC-0004 §8.4): each vector combines two defects,
	// so that a verifier running the sub-steps in another order reports
	// another result. Appended here so that earlier numbers are unchanged.
	// ------------------------------------------------------------------
	withExtension := set(v1, "extensions", canonical.Object())
	add("order-lineage-element-before-next", "invalid",
		"RFC-0004 A7.2 (L[k] is checked completely before L[k + 1]): V1c (version 3) with lineage [V1b, V1 plus an unknown member extensions]: L[0] passes A1–A5 but its version is 2, not 1 (E_LINEAGE), before L[1] would fail A1 (E_SCHEMA).",
		inv(), full(v1c, L(v1b, withExtension)), expInvalid("E_LINEAGE"))
	add("order-lineage-count-before-elements", "indeterminate",
		"RFC-0004 A7.1 precedes A7.2, ADR-0008 (A7 details): V1c (version 3) with lineage [V1 plus an unknown member extensions] only (|L| = 1 < 2) and every consent (agreement_id V1) halts with E_LINEAGE_MISSING before its element is inspected (it would fail A1, E_SCHEMA): version_id set, agreement_id, lineage, depends_on, delegation_revocation and authority null.",
		inv(), pretty(versionBundle(v1c, L(withExtension), g.allVConsents(v1c, L(v1, v1b))...)), expLineageMissing(v1cID))
	baseAndDrop := ver2Of(mvpAgr, func(a *agreement.Agreement) { a.Nonce = nonce("version two-party v2 drop bob wrong base"); dropBob(a) })
	add("order-link-before-dropped", "invalid",
		"RFC-0004 A7.3 precedes A7.4: a version 2 whose base is the MVP agreement's version_id (not vid(V1)) and whose participants are Alice and Charlie (Bob, a participant of V1, dropped), with lineage [V1]: the base comparison fails (E_LINEAGE) before the dropped participant would (E_PARTICIPANT_DROPPED).",
		inv(), full(baseAndDrop, L(v1)), expInvalid("E_LINEAGE"))

	// ------------------------------------------------------------------
	// Lineage elements are checked by A1–A5 only (RFC-0004 A7): A8, the
	// self-dependency check of A7.5 and resolves apply to the agreement
	// being verified, never to its lineage elements.
	// ------------------------------------------------------------------
	v1Majority := set(v1, "consent.rule", S("majority"))
	overMajority := ver2Of(v1Majority, nil)
	add("lineage-element-consent-rule-majority", "valid",
		`RFC-0004 A7, A8: the only lineage element is V1 with consent.rule "majority" (an unsupported rule that matches the pattern); the version 2 (V1b's content, base vid of that element) has rule "unanimous" and every consent. A8 applies to the agreement being verified only, so nothing is noted. VALID, agreement_id = vid of the element.`,
		inv(), full(overMajority, L(v1Majority)), valid(agreement.VersionID(overMajority), agreement.VersionID(v1Majority)))
	selfDepA := v1bA
	selfDepA.Nonce = nonce("version two-party v2 element self dependency")
	selfDepA.DependsOn = []agreement.Dependency{{Agreement: v1ID}}
	selfDepElem := selfDepA.Value()
	overSelfDepA := nextVersion(selfDepA, "two-party v3 over self dependency", "2026-12-08T11:30:00Z")
	overSelfDepA.DependsOn = nil
	overSelfDep := overSelfDepA.Value()
	add("lineage-element-self-dependency", "valid",
		"RFC-0004 A7.2, A7.5: a version 3 (without depends_on) whose lineage is [V1, D], where D is a version 2 of V1 whose depends_on names its own agreement_id V1 (D verified itself would be E_DEPENDENCY); self-dependency is checked for the agreement being verified only. VALID, agreement_id V1, lineage [V1, D].",
		inv("AN-002"), full(overSelfDep, L(v1, selfDepElem)), valid(agreement.VersionID(overSelfDep), v1ID, agreement.VersionID(selfDepElem)))
	v1Resolves := withMember(v1, "lineage element resolves", "resolves", res(key, agreement.OutcomeException, nil))
	overResolves := ver2Of(v1Resolves, nil)
	add("lineage-element-resolves", "valid",
		"RFC-0004 A7, §10.4: the only lineage element is V1 carrying resolves {versions: two filler version_ids, outcome exception}; the version 2 (V1b's content, base vid of that element) carries no resolves. The resolves of a lineage element is checked for syntax only and has no other effect. VALID.",
		inv("AN-005"), full(overResolves, L(v1Resolves)), valid(agreement.VersionID(overResolves), agreement.VersionID(v1Resolves)))

	// ------------------------------------------------------------------
	// Limits of base, depends_on and resolves (RFC-0004 §4, A1).
	// ------------------------------------------------------------------
	upperV1 := "sha256:" + strings.ToUpper(strings.TrimPrefix(v1ID, "sha256:"))
	a1("schema-base-not-hashref", "RFC-0004 A1, §4: V1b with base vid(V1) written in uppercase hex (not a hashref), with lineage [V1]; A1 rejects it, before A7.3 would compare it with vid(V1)",
		full(set(v1b, "base", S(upperV1)), L(v1)))
	a1("schema-depends-on-version-not-hashref", "RFC-0004 A1, §4: one depends_on entry (the MVP agreement) whose version is a hashref with 63 hex digits",
		full(depAgr("version not hashref", canonical.Array(dep(mvpID, pin[:len(pin)-1]))), nil))
	res17 := sortedIDs(fillers("conflicting version", agreement.MaxResolves+1))
	resValid("resolves-16-versions", "RFC-0004 §4, §10.4: resolves.versions with 16 version_ids (the maximum), strictly ascending. VALID.",
		resAgr("16 versions", res(res17[:agreement.MaxResolves], agreement.OutcomeException, nil)))
	instr17 := sortedIDs(fillers("resolution instrument", agreement.MaxInstruments+1))
	resValid("resolves-16-instruments", "RFC-0004 §4, §10.4: resolves.instruments with 16 version_ids (the maximum), strictly ascending, outcome amendment. VALID.",
		resAgr("16 instruments", res(key, agreement.OutcomeAmendment, instr17[:agreement.MaxInstruments])))
	a1("schema-resolves-17-instruments", "RFC-0004 A1, §4: resolves.instruments with 17 version_ids (1–16)",
		full(resAgr("17 instruments", res(key, agreement.OutcomeAmendment, instr17)), nil))
	a1("schema-resolves-instruments-empty", "RFC-0004 A1, §4: resolves.instruments is [] (1–16 entries when present)",
		full(resAgr("instruments empty", res(key, agreement.OutcomeAmendment, []string{})), nil))
	a1("schema-resolves-versions-duplicate", "RFC-0004 A1, §4: resolves.versions with the same version_id twice (not strictly ascending)",
		full(resAgr("versions duplicate", res([]string{key[0], key[0]}, agreement.OutcomeException, nil)), nil))
	a1("schema-resolves-instruments-duplicate", "RFC-0004 A1, §4: resolves.instruments with the same version_id twice (not strictly ascending)",
		full(resAgr("instruments duplicate", res(key, agreement.OutcomeAmendment, []string{instrument, instrument})), nil))

	// ------------------------------------------------------------------
	// Added by warded/0.6 (RFC-0004 §14.2): the lineage element rule for
	// warded/0.5. Returned apart (see m2Vectors).
	// ------------------------------------------------------------------
	n := len(vs)
	elem("lineage-element-spec-0-5", `RFC-0004 A7.2, A1, §14.2: the only lineage element is V1 with spec "warded/0.5" (a warded/0.5 agreement cannot be named in a lineage, ADR-0008 D4) (E_SCHEMA).`,
		set(v1, "spec", S("warded/0.5")), "E_SCHEMA")

	// ------------------------------------------------------------------
	// Added by warded/0.7 (RFC-0004 §14.1): the lineage element rule for
	// warded/0.6, the previous version. Returned apart (see m2Vectors).
	// ------------------------------------------------------------------
	n6 := len(vs)
	elem("lineage-element-spec-0-6", `RFC-0004 A7.2, A1, §14.1: the only lineage element is V1 with spec "warded/0.6" (a warded/0.6 agreement must be re-minted under warded/0.7 to be named in a lineage, ADR-0008 D4) (E_SCHEMA).`,
		set(v1, "spec", S("warded/0.6")), "E_SCHEMA")

	return vs[:n:n], vs[n:n6:n6], vs[n6:]
}

// strVals returns list as a JSON array of strings, in the given order.
func strVals(list []string) canonical.Value {
	out := make([]canonical.Value, len(list))
	for i, s := range list {
		out[i] = S(s)
	}
	return canonical.Array(out...)
}
