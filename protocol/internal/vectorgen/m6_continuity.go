// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"fmt"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/negotiation"
	"github.com/wardedhq/warded/protocol/request"
)

// carryAt is the created_at of the carry-forward versions of the
// continuity vectors (RFC-0004 §10.2).
const carryAt = "2026-12-08T11:30:00Z"

// memberOrder is the member order of RFC-0004 §4, per member of an
// agreement ("" is the agreement itself), used to print values built from
// fixtures like the other agreements of the vectors. Printing order never
// changes canonical bytes.
var memberOrder = map[string][]string{
	"":             {"type", "spec", "version", "base", "nonce", "created_at", "title", "intent", "participants", "commitments", "consent", "validity", "origin", "depends_on", "resolves"},
	"participants": {"actor", "role"},
	"commitments":  {"id", "by", "text"},
	"consent":      {"rule"},
	"validity":     {"not_before", "not_after"},
	"depends_on":   {"agreement", "version"},
	"resolves":     {"versions", "outcome", "instruments"},
}

// rfcOrder returns a copy of the agreement value v with its members in
// the order of RFC-0004 §4 (members it does not list last, in their
// order).
func rfcOrder(v canonical.Value) canonical.Value { return reorder(v, "") }

func reorder(v canonical.Value, ctx string) canonical.Value {
	switch v.Kind {
	case canonical.KindArray:
		c := v.Clone()
		for i := range c.Elems {
			c.Elems[i] = reorder(c.Elems[i], ctx)
		}
		return c
	case canonical.KindObject:
		order := memberOrder[ctx]
		child := func(name string) string {
			if ctx == "" {
				return name
			}
			return "-"
		}
		out := canonical.Object()
		listed := map[string]bool{}
		for _, name := range order {
			listed[name] = true
			if x, ok := v.Get(name); ok {
				out.Set(name, reorder(x, child(name)))
			}
		}
		for _, m := range v.Members {
			if !listed[m.Name] {
				out.Set(m.Name, reorder(m.Value, child(m.Name)))
			}
		}
		return out
	}
	return v
}

// carry returns the carry-forward of the agreement value prev (RFC-0004
// §10.2): spec warded/0.8, version prev.version + 1, base vid(prev), a
// fresh nonce for label and created_at carryAt; every other member is
// kept as it is.
func carry(prev canonical.Value, label string) canonical.Value {
	return carryOver(prev, prev, label)
}

// carryOver is carry(prev, label) with base vid(base) instead of vid(prev):
// a correct next version of prev placed over another lineage element.
func carryOver(prev, base canonical.Value, label string) canonical.Value {
	ver, _ := prev.Get("version")
	v := prev.Clone()
	v.Set("spec", S(agreement.Spec))
	v.Set("version", canonical.Int(ver.Int+1))
	v.Set("base", S(agreement.VersionID(base)))
	v.Set("nonce", S(identity.EncodeB64URL(nonce("carry-forward "+label))))
	v.Set("created_at", S(carryAt))
	return rfcOrder(v)
}

// bundle07 is the warded/0.7 bundle of the warded/0.7 version 1 a, as the
// warded/0.7 generator wrote it: one self-signed consent per participant,
// payloads and bundle labelled warded/0.7. For F1 it is byte for byte the
// bundle of agreement/001-valid-two-party of warded/0.7.
func (g *gen) bundle07(a canonical.Value) canonical.Value {
	ps, _ := a.Get("participants")
	var cs []canonical.Value
	for _, p := range ps.Elems {
		actor, _ := p.Get("actor")
		role, _ := p.Get("role")
		name := g.byDID[actor.Str].name
		cs = append(cs, g.signAs(set(g.payload(a, name, role.Str), "spec", S(fixturesSpec)), name))
	}
	return set(agreement.Bundle(rfcOrder(a), cs...), "spec", S(fixturesSpec))
}

// part and comm are a participant and a commitment of a test identity.
func (g *gen) part(name, role string) canonical.Value {
	return canonical.Object(canonical.M("actor", S(g.did(name))), canonical.M("role", S(role)))
}

func (g *gen) comm(id, name, text string) canonical.Value {
	return canonical.Object(canonical.M("id", S(id)), canonical.M("by", S(g.did(name))), canonical.M("text", S(text)))
}

// contMaterial holds the objects shared by the continuity vectors of
// agreement/, negotiation/ and request/.
type contMaterial struct {
	cf       canonical.Value // CF: carry(F1), the version 2 of cont-carry-forward-f1
	cfID     string
	cfBundle canonical.Value // CF's bundle: lineage [F1], both consents
	f1Bundle canonical.Value // F1's warded/0.7 bundle (agreement/001-valid-two-party of warded/0.7)
}

func (g *gen) cont() contMaterial {
	f1 := g.fx.F1.value
	var c contMaterial
	c.cf = carry(f1, "f1")
	c.cfID = agreement.VersionID(c.cf)
	c.cfBundle = g.fullVersionBundle(c.cf, []canonical.Value{f1})
	c.f1Bundle = g.bundle07(f1)
	if a, _ := c.f1Bundle.Get("agreement"); agreement.VersionID(a) != g.fx.F1.vid {
		panic("vectorgen: F1's warded/0.7 bundle does not embed F1")
	}
	return c
}

// continuityAgreementVectors returns the agreement vectors of
// agreement continuity (testvectors/README.md, "Required coverage for M6
// continuity"): carry-forwards of the frozen warded/0.7 fixtures and the
// rules of RFC-0004 §4.1 and A7.2 around them. Every expected result is
// written by hand from RFC-0004 §4.1, §8 and §9; the agreement_id of each
// VALID carry-forward is the one the manifest records (the expected result
// of the fixture's source vector under warded/0.7). Only identifiers are
// computed.
func (g *gen) continuityAgreementVectors() []agrVector {
	var vs []agrVector
	add := func(name, category, fixture, desc string, inv []string, bundle canonical.Value, exp expected) {
		f := ""
		if fixture != "" {
			f = fixtureRef(fixture)
		}
		vs = append(vs, agrVector{name: name, desc: desc, category: category, invariants: inv, at: verifyAt, bundle: pretty(bundle), exp: exp, fixture: f})
	}
	inv := func(ids ...string) []string { return ids }
	L := func(ls ...canonical.Value) []canonical.Value { return ls }
	fx := g.fx
	f1, f2, f3, f4, f5 := fx.F1.value, fx.F2.value, fx.F3.value, fx.F4.value, fx.F5.value
	c := g.cont()
	vid := agreement.VersionID
	full := func(agr canonical.Value, lineage ...canonical.Value) canonical.Value {
		if len(lineage) == 0 {
			return g.fullBundle(agr)
		}
		return g.fullVersionBundle(agr, lineage)
	}
	valid := func(agr canonical.Value, lineage ...string) expected {
		return lineageOf(expValid(vid(agr), "WITHIN_VALIDITY"), lineage...)
	}
	ab := canonical.Array(g.part("alice", "resource-owner"), g.part("bob", "counterparty"))

	// ------------------------------------------------------------------
	// Carry-forwards (RFC-0004 §4.1, A7.2, §10.2)
	// ------------------------------------------------------------------
	add("cont-carry-forward-f1", "valid", "F1",
		fmt.Sprintf("RFC-0004 §4.1, A1, A7.2, §10.2 (carry-forward): CF, a warded/0.8 version 2 of the frozen warded/0.7 fixture F1 (continuity/warded-0.7/F1, the agreement of agreement/001-valid-two-party of warded/0.7: alice resource-owner, bob counterparty), with base vid(F1), a fresh nonce, created_at %s and the participants, commitments and validity of F1; lineage [F1], its bytes unchanged; both consents warded/0.8, self-signed, with agreement_id vid(F1). The lineage element passes A1 in continuity mode (warded/0.7 is in the continuity set) and A2–A5. VALID; agreement_id = vid(F1) = %s, the agreement_id recorded for F1 under warded/0.7; lineage [vid(F1)].", carryAt, fx.F1.aid),
		inv("AN-004", "AN-006", "NEG-006"), c.cfBundle, valid(c.cf, fx.F1.vid))
	v3f2 := carry(f2, "f2")
	add("cont-carry-forward-f2", "valid", "F2",
		fmt.Sprintf("RFC-0004 §4.1, A7.2, §10.2: a warded/0.8 version 3 of the warded/0.7 fixture F2 (version 2 of F1, agreement/310-amend-version-2 of warded/0.7), base vid(F2), with lineage [F1, F2] (both warded/0.7, ranks 0 and 0) and both consents. VALID; agreement_id = vid(F1) = %s, as recorded for F2 under warded/0.7; lineage [vid(F1), vid(F2)].", fx.F1.aid),
		inv("AN-006"), full(v3f2, f1, f2), valid(v3f2, fx.F1.vid, fx.F2.vid))
	cfChanged := set(set(set(carry(f1, "f1 changed"),
		"participants", canonical.Array(g.part("alice", "resource-owner"), g.part("bob", "counterparty"), g.part("charlie", "participant"))),
		"commitments", canonical.Array(g.comm("c1", "bob", "Bob answers scheduling requests within 1 business day."), g.comm("c2", "charlie", "Charlie confirms or declines each proposed slot."))),
		"validity.not_after", S("2028-12-08T00:00:00Z"))
	add("cont-carry-forward-f1-changed", "valid", "F1",
		"RFC-0004 §4.1, A7.4, §10.2: a warded/0.8 version 2 of F1 that narrows bob's commitment, adds charlie (participant) with a commitment, and extends validity to 2028-12-08; lineage [F1]; alice, bob and charlie consent. Participants may be added, never removed (A7.4). VALID; agreement_id = vid(F1); lineage [vid(F1)].",
		inv("AN-004", "AN-006"), full(cfChanged, f1), valid(cfChanged, fx.F1.vid))
	v3mixed := carry(c.cf, "v3 mixed")
	add("cont-carry-forward-v3-mixed-labels", "valid", "F1",
		"RFC-0004 §4.1, A7.2 (label order): a warded/0.8 version 3 whose lineage is [F1, CF] (labels warded/0.7, warded/0.8, then warded/0.8 for the agreement: ranks 0, 1, 1, never decreasing). VALID; agreement_id = vid(F1); lineage [vid(F1), vid(CF)].",
		inv("AN-006"), full(v3mixed, f1, c.cf), valid(v3mixed, fx.F1.vid, c.cfID))

	k := g.alice()
	binc := g.incs["bob-w"]
	rBoth := []idReport{g.report(k.inc, -1), g.report(binc, -1)}
	v2f3 := carry(f3, "f3")
	add("cont-carry-forward-f3-warded", "valid", "F3",
		"RFC-0004 §4.1, RFC-0002 §5.8: a warded/0.8 version 2 of the warded/0.7 fixture F3 (agreement/392-kel-all-warded of warded/0.7: participants alice-w and bob-w, two did:warded identities), lineage [F3]; key_events are F3's key events (the inceptions of alice-w and bob-w) carried unchanged, since key events carry no spec; each consent is self-signed by the op key of its inception. The did:warded identifiers are unchanged. VALID; agreement_id = vid(F3); key_revocation unchecked; two reports at sequence 0; key_basis [].",
		inv("NEG-010"), agreement.WithKeyEvents(full(v2f3, f3), fx.F3.keyEvents),
		withKeys(valid(v2f3, fx.F3.vid), "unchecked", rBoth))
	v2f4 := del(carry(f4, "f4"), "resolves")
	add("cont-carry-forward-f4-resolves", "valid", "F4",
		"RFC-0004 §4.1, A7 (closing paragraph): a warded/0.8 version 2 of the warded/0.7 fixture F4 (the lineage element of agreement/378-lineage-element-resolves of warded/0.7, a version 1 carrying resolves), lineage [F4]; version 2 does not restate resolves (RFC-0004 §10.2 step 2). The resolves member of the lineage element has no effect. VALID; agreement_id = vid(F4).",
		inv("AN-006"), full(v2f4, f4), valid(v2f4, fx.F4.vid))
	v2f5 := set(carry(f5, "f5"), "consent.rule", S(agreement.RuleUnanimous))
	add("cont-carry-forward-f5-majority", "valid", "F5",
		`RFC-0004 §4.1, A7 (closing paragraph), A8: a warded/0.8 version 2 of the warded/0.7 fixture F5 (the lineage element of agreement/376-lineage-element-consent-rule-majority of warded/0.7, whose consent.rule is "majority"), consent.rule "unanimous", lineage [F5]. A8 does not apply to lineage elements. VALID; agreement_id = vid(F5).`,
		inv("AN-006"), full(v2f5, f5), valid(v2f5, fx.F5.vid))
	depA := g.twoParty()
	depA.Nonce = nonce("two-party continuity depends on F4")
	depA.DependsOn = []agreement.Dependency{{Agreement: fx.F4.aid}}
	dep := depA.Value()
	add("cont-depends-on-f4", "valid", "",
		"RFC-0004 §10.3, A7.5: a warded/0.8 version 1 (the two-party content) whose depends_on names the agreement_id of the warded/0.7 fixture F4; depends_on is an identifier, never evaluated, whatever the version that minted its target. VALID; depends_on echoed; dependency_check unsupported.",
		inv("AN-002"), full(dep), withDeps(expValid(vid(dep), "WITHIN_VALIDITY"), depEntry{Agreement: fx.F4.aid}))
	rotated := g.signAs(g.vpayload(v2f3, L(f3), "alice-w", "resource-owner"), "alice-op-2")
	add("cont-carry-forward-f3-rotated", "valid", "F3",
		"RFC-0004 §4.1, RFC-0002 §7.1 KS6: cont-carry-forward-f3-warded after alice-w's hard rotation 1 (alice-op-2, declaring alice-op-1 compromised), appended to F3's key events; alice-w consents with alice-op-2, the current key. Key compromise around the bump is handled by the key events, which carry no spec. VALID; agreement_id = vid(F3); key_revocation unchecked; alice-w's report at sequence 1, compromised [alice-op-1]; key_basis [].",
		inv("NEG-010"), agreement.WithKeyEvents(versionBundle(v2f3, L(f3), rotated, g.vconsent(v2f3, L(f3), "bob-w", "counterparty")), append(append([]canonical.Value{}, fx.F3.keyEvents...), k.r1h.env)),
		withKeys(valid(v2f3, fx.F3.vid), "unchecked", []idReport{g.report(k.r1h, -1, "alice-op-1"), g.report(binc, -1)}))

	// Delegated consent to a carry-forward (RFC-0003 §7.3).
	delegated := func(l link, st canonical.Value) canonical.Value {
		return agreement.WithLineage(agreement.BundleWith(c.cf,
			vals(g.dvconsent(c.cf, L(f1), "alice", "resource-owner", "agent-a", l.id), g.vconsent(c.cf, L(f1), "bob", "counterparty")),
			vals(l.env), vals(st)), L(f1))
	}
	scoped := g.scopedLink("alice", "agent-a", "resource-owner", "continuity CF", []string{c.cfID})
	add("cont-carry-forward-f1-delegated", "valid", "F1",
		"RFC-0003 §7.3, RFC-0004 §10.2 step 4: CF with alice's consent given by agent-a under a one-link chain from alice whose root lists agreements [vid(CF)], the exact new version, with a fresh status; bob's consent self-signed. VALID; agreement_id = vid(F1); one authority entry.",
		inv("NEG-003", "NEG-005"), delegated(scoped.link, scoped.status),
		withAuth(valid(c.cf, fx.F1.vid), "fresh", scoped.entry))
	old := g.scopedLink("alice", "agent-a", "resource-owner", "continuity CF old version", []string{fx.F1.vid})
	add("cont-carry-forward-f1-delegated-old-version", "adversarial", "",
		"RFC-0003 §7.3, C13: as cont-carry-forward-f1-delegated with a root listing agreements [vid(F1)] only: a grant scoped to the warded/0.7 version does not reach its carry-forward. INVALID E_SCOPE.",
		inv("NEG-003", "NEG-005"), delegated(old.link, old.status), expInvalid("E_SCOPE"))
	cpD := g.dbase("alice", "agent-a", "continuity CF counterparties")
	cp := g.link(cpD)
	add("cont-carry-forward-f1-delegated-counterparties-root", "adversarial", "",
		"RFC-0003 §7.3 (root rule), C13: as cont-carry-forward-f1-delegated with a root listing counterparties [bob] and no agreements: a version n >= 2 needs a root agreements caveat with its exact version_id. INVALID E_SCOPE.",
		inv("NEG-003", "NEG-005"), delegated(cp, g.status("alice", stAt, []string{cp.id}, nil)), expInvalid("E_SCOPE"))

	// The longest lineage across the bump: F1, F2, then versions 3 to 31
	// under warded/0.8, and version 32.
	long := []canonical.Value{f1, f2}
	for v := 3; v <= agreement.MaxVersion; v++ {
		long = append(long, carry(long[len(long)-1], fmt.Sprintf("long %d", v)))
	}
	longIDs := make([]string, agreement.MaxLineage)
	for i, l := range long[:agreement.MaxLineage] {
		longIDs[i] = vid(l)
	}
	top := long[agreement.MaxLineage]
	add("cont-carry-forward-longest", "valid", "F2",
		"RFC-0004 §4, §7, A7.2: version 32 over a lineage of 31 elements, the longest legal lineage: F1 and F2 (warded/0.7), then versions 3 to 31 (warded/0.8, each a carry-forward of the previous one). VALID; agreement_id = vid(F1); lineage of 31 ids.",
		inv("AN-006"), full(top, long[:agreement.MaxLineage]...), valid(top, longIDs...))

	// ------------------------------------------------------------------
	// Labels outside the continuity set (RFC-0004 §4.1, A1 continuity
	// mode, A7.2): the lineage element is F1 with one change, and the
	// agreement a correct carry-forward of F1 whose base is vid of that
	// element, so that the element is the only defect.
	// ------------------------------------------------------------------
	element := func(name, what string, elem canonical.Value, code string) {
		agr := carryOver(f1, elem, name)
		add(name, "invalid", "",
			fmt.Sprintf("RFC-0004 §4.1, A7.2: a warded/0.8 version 2 of F1 whose only lineage element is F1 with %s (base vid of that element). The element fails A%s in continuity mode. INVALID %s.", what, stepOf(code), code),
			inv(), full(agr, elem), expInvalid(code))
	}
	element("cont-element-spec-0-9", `spec "warded/0.9" (a later version is not in the continuity set)`, set(f1, "spec", S("warded/0.9")), "E_SCHEMA")
	element("cont-element-spec-0-70", `spec "warded/0.70" (membership is exact string equality)`, set(f1, "spec", S("warded/0.70")), "E_SCHEMA")
	element("cont-element-spec-capitalized", `spec "Warded/0.7"`, set(f1, "spec", S("Warded/0.7")), "E_SCHEMA")
	element("cont-element-spec-trailing-space", `spec "warded/0.7 " (a trailing space)`, set(f1, "spec", S("warded/0.7 ")), "E_SCHEMA")
	element("cont-element-spec-number", "spec the number 7 (not a string)", set(f1, "spec", canonical.Int(7)), "E_SCHEMA")
	element("cont-element-spec-absent", "no spec member", del(f1, "spec"), "E_SCHEMA")
	element("cont-element-unknown-member", "an unknown member extensions ({}), its label warded/0.7: the warded/0.7 schema is the current one (RFC-0004 §4.1)", set(f1, "extensions", canonical.Object()), "E_SCHEMA")
	element("cont-element-duplicate-participant", "alice listed twice (a second time as agent), its label warded/0.7",
		set(f1, "participants", canonical.Array(g.part("alice", "resource-owner"), g.part("bob", "counterparty"), g.part("alice", "agent"))), "E_DUPLICATE_PARTICIPANT")
	badKey := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	element("cont-element-bad-key", fmt.Sprintf("alice's actor replaced by %s (a rejected key encoding, RFC-0002 §3 rule 6), its label warded/0.7", badKey),
		set(f1, "participants.0.actor", S(badKey)), "E_KEY")
	element("cont-element-unknown-author", "its commitment c1 attributed to charlie, who is not a participant, its label warded/0.7",
		set(f1, "commitments.0.by", S(g.did("charlie"))), "E_UNKNOWN_PARTICIPANT")
	element("cont-element-validity", "validity not_after equal to not_before (2026-12-08T00:00:00Z), its label warded/0.7",
		set(f1, "validity.not_after", S(notBefore)), "E_VALIDITY")

	// ------------------------------------------------------------------
	// Label order and hash binding (RFC-0004 A7.2, A7.3)
	// ------------------------------------------------------------------
	w1A := g.twoParty()
	w1A.Nonce = nonce("two-party continuity regression")
	w1 := w1A.Value()
	w2 := set(carry(w1, "regression v2"), "spec", S(fixturesSpec))
	w3 := carry(w2, "regression v3")
	add("cont-lineage-label-regression", "invalid", "",
		"RFC-0004 §4.1, A7.2 (label order): a warded/0.8 version 3 whose lineage is [W1, W2], W1 a warded/0.8 version 1 and W2 a version 2 of W1 labelled warded/0.7, base vid(W1). Both pass A1 in continuity mode, but rank(W1) = 1 > rank(W2) = 0: labels never decrease along a lineage. INVALID E_LINEAGE.",
		inv("AN-006"), full(w3, w1, w2), expInvalid("E_LINEAGE"))
	abc := canonical.Array(g.part("alice", "resource-owner"), g.part("bob", "counterparty"), g.part("charlie", "participant"))
	x1 := set(set(w1, "participants", abc), "nonce", S(identity.EncodeB64URL(nonce("two-party continuity regression dropped"))))
	x2 := set(carry(x1, "regression dropped v2"), "spec", S(fixturesSpec))
	x3 := set(carry(x2, "regression dropped v3"), "participants", ab)
	add("cont-lineage-label-regression-dropped", "invalid", "",
		"RFC-0004 A7.2 precedes A7.4: as cont-lineage-label-regression with alice, bob and charlie in W1 and W2, and a version 3 that drops charlie. The label order fails at A7.2 before the removal is seen at A7.4: INVALID E_LINEAGE, not E_PARTICIPANT_DROPPED.",
		inv("AN-006"), full(x3, x1, x2), expInvalid("E_LINEAGE"))
	o0 := set(f1, "spec", S("warded/0.9"))
	o1 := set(carry(o0, "order v2"), "version", canonical.Int(3))
	o2 := set(carry(o1, "order v3"), "version", canonical.Int(3))
	add("cont-element-order-spec-before-version", "invalid", "",
		`RFC-0004 A7.2 (L[k] is checked completely before L[k + 1]): a warded/0.8 version 3 whose lineage is [F1 relabelled "warded/0.9", a warded/0.8 next version of it whose version is 3 instead of 2]. L[0] fails A1 in continuity mode (E_SCHEMA) before L[1]'s version is checked (E_LINEAGE). INVALID E_SCHEMA.`,
		inv(), full(o2, o0, o1), expInvalid("E_SCHEMA"))
	relabelled := set(f1, "spec", S(agreement.Spec))
	add("cont-element-relabelled-0-8", "adversarial", "",
		`RFC-0004 §4.1, A7.3 (the label is hash-bound): CF's bundle with its lineage element replaced by F1 relabelled "warded/0.8" (otherwise F1's bytes). The element passes A1 and A2–A5, but vid(element) differs from vid(F1), which CF's base names. INVALID E_LINEAGE: a lineage element cannot be re-minted under another label.`,
		inv("AN-006"), full(c.cf, relabelled), expInvalid("E_LINEAGE"))

	// ------------------------------------------------------------------
	// What continuity does not cover (RFC-0004 §4.1)
	// ------------------------------------------------------------------
	add("cont-agreement-f1-current-mode", "invalid", "",
		"RFC-0004 §4.1, A1 (current mode): a warded/0.8 bundle whose agreement is F1 itself (warded/0.7), with warded/0.8 consents of alice and bob to vid(F1). The bundle agreement is checked in current mode: only warded/0.8. INVALID E_SCHEMA.",
		inv(), agreement.Bundle(rfcOrder(f1), g.allConsents(f1)...), expInvalid("E_SCHEMA"))
	add("cont-f1-original-bundle", "indeterminate", "",
		"RFC-0004 B1, §4.1, §14.1: F1's original warded/0.7 bundle (byte for byte the bundle of agreement/001-valid-two-party of warded/0.7, VALID under warded/0.7) halts at B1. A warded/0.7 record is reproduced with the warded/0.7 verifier, or carried forward. INDETERMINATE E_UNSUPPORTED_SPEC; everything null.",
		inv(), c.f1Bundle, expIndet("E_UNSUPPORTED_SPEC", "", nil))
	consents07, _ := c.f1Bundle.Get("consents")
	add("cont-carry-forward-f1-old-consents", "invalid", "",
		"RFC-0004 §4.1, C1: CF's bundle carrying F1's original warded/0.7 consents instead of new ones. Consents are never carried forward: every participant consents again under the current rules. INVALID E_SCHEMA (the consent payload's spec).",
		inv(), versionBundle(c.cf, L(f1), consents07.Elems...), expInvalid("E_SCHEMA"))
	add("cont-carry-forward-f1-consents-name-f1", "invalid", "",
		"RFC-0004 C2: CF's bundle whose consents are warded/0.8 consents of alice and bob to F1 (version_id vid(F1)), not to CF. INVALID E_WRONG_AGREEMENT.",
		inv(), versionBundle(c.cf, L(f1), g.allConsents(f1)...), expInvalid("E_WRONG_AGREEMENT"))
	d07P := set(scoped.link.d.Value(), "spec", S(fixturesSpec))
	d07ID := authority.DelegationID(d07P)
	d07 := link{id: d07ID, env: authority.SignDelegation(d07P, g.actors["alice"].sk)}
	add("cont-carry-forward-f1-delegation-0-7", "invalid", "",
		`RFC-0004 §4.1, D1: cont-carry-forward-f1-delegated with its delegation relabelled "warded/0.7" (re-signed; the consent's authority and the status name its new delegation_id). Continuity covers lineage elements only: delegations are re-issued. INVALID E_SCHEMA.`,
		inv(), delegated(d07, g.status("alice", stAt, []string{d07ID}, nil)), expInvalid("E_SCHEMA"))
	replaced := set(set(carry(f1, "f1 replaced"),
		"participants", canonical.Array(g.part("alice", "resource-owner"), g.part("charlie", "counterparty"))),
		"commitments", canonical.Array(g.comm("c1", "charlie", "Charlie answers scheduling requests within 2 business days.")))
	add("cont-carry-forward-f1-replaced-actor", "invalid", "",
		"RFC-0004 A7.4: a warded/0.8 version 2 of F1 that replaces bob by charlie (alice and charlie consent), lineage [F1]. A carry-forward keeps every participant of F1. INVALID E_PARTICIPANT_DROPPED.",
		inv("AN-006"), full(replaced, f1), expInvalid("E_PARTICIPANT_DROPPED"))
	add("cont-carry-forward-f1-no-lineage", "indeterminate", "",
		"RFC-0004 A7.1: CF's bundle without its lineage (both consents, agreement_id vid(F1)). INDETERMINATE E_LINEAGE_MISSING; version_id vid(CF), everything else null.",
		inv(), agreement.Bundle(c.cf, g.allVConsents(c.cf, L(f1))...), expLineageMissing(c.cfID))
	selfDep := func(name, what string, d agreement.Dependency) {
		e := canonical.Object(canonical.M("agreement", S(d.Agreement)))
		if d.Version != "" {
			e.Set("version", S(d.Version))
		}
		agr := set(carry(f1, name), "depends_on", canonical.Array(e))
		add(name, "invalid", "",
			"RFC-0004 A7.5, §10.3: a warded/0.8 version 2 of F1, lineage [F1], whose depends_on "+what+". INVALID E_DEPENDENCY.",
			inv("AN-002"), full(agr, f1), expInvalid("E_DEPENDENCY"))
	}
	selfDep("cont-carry-forward-f1-depends-on-own-agreement", "names its own agreement_id, vid(F1)", agreement.Dependency{Agreement: fx.F1.aid})
	selfDep("cont-carry-forward-f1-depends-on-lineage-version", "names another agreement (F4) but pins version vid(F1), an element of its own lineage_ids", agreement.Dependency{Agreement: fx.F4.aid, Version: fx.F1.vid})
	return vs
}

// stepOf is the RFC-0004 step (A1–A5) that reports code for an agreement
// object.
func stepOf(code string) string {
	switch code {
	case "E_DUPLICATE_PARTICIPANT":
		return "2"
	case "E_KEY":
		return "3"
	case "E_UNKNOWN_PARTICIPANT":
		return "4"
	case "E_VALIDITY":
		return "5"
	}
	return "1"
}

// contGenesis is a genesis founded by alice and bob for the continuity
// negotiation vectors; origin lists the given identifiers.
func (g *gen) contGenesis(label string, origin ...string) canonical.Value {
	return negotiation.Genesis{
		Nonce:     nonce("negotiation continuity " + label),
		CreatedAt: genesisAt,
		Title:     "Calendar coordination across protocol versions",
		Intent:    "Carry the calendar coordination forward to warded/0.8.",
		Founders:  []string{g.did("alice"), g.did("bob")},
		Policy:    negotiation.PolicyMemberInvite,
		Origin:    origin,
	}.Value()
}

// continuityNegotiationVectors returns the negotiation vectors of
// agreement continuity (testvectors/README.md, "Required coverage for M6
// continuity"): warded/0.7 agreements and their carry-forwards as
// candidates and conflict subjects (RFC-0005 §9.8.1, §10.4.2). Every
// expected result is written by hand from RFC-0005 §9–§11 and RFC-0004;
// only identifiers are computed.
func (g *gen) continuityNegotiationVectors() []negVector {
	var vs []negVector
	add := func(name, category, fixture, desc string, inv []string, bundle []byte, exp negExpected) {
		f := ""
		if fixture != "" {
			f = fixtureRef(fixture)
		}
		vs = append(vs, negVector{name: name, desc: desc, category: category, invariants: inv, at: verifyAt, bundle: bundle, exp: exp, fixture: f})
	}
	inv := func(ids ...string) []string { return ids }
	ags := func(b ...canonical.Value) []canonical.Value { return b }
	ab := []string{"alice", "bob"}
	fx := g.fx
	f4 := fx.F4.value
	c := g.cont()
	vid := agreement.VersionID
	halted := rp(expIndet("E_UNSUPPORTED_SPEC", "", nil))
	cfValid := rp(lineageOf(expValid(c.cfID, "WITHIN_VALIDITY"), fx.F1.vid))
	f4Bundle := g.bundle07(f4)

	// The proposal of F1's warded/0.7 bundle.
	s := g.scenario(g.contGenesis("f1"))
	e1 := s.join("alice", tm(11), nil)
	e2 := s.join("bob", tm(12), nil)
	e3 := s.propose("bob", tm(13), fx.F1.vid, nil, e1, e2)
	f1Cand := func(status string, rejectedBy ...string) candExp {
		return g.cand(candSpec{v: fx.F1.vid, props: []nev{e3}, participants: ab, rejectedBy: rejectedBy, status: status, result: halted})
	}
	add("cont-proposed-f1-original-bundle", "valid", "F1",
		"RFC-0005 §9.8.1, §10.1, RFC-0004 §4.1: alice and bob join; bob proposes vid(F1), whose element is F1's original warded/0.7 bundle (agreement/001-valid-two-party of warded/0.7). Its run halts at RFC-0004 B1, but Structure reads the agreement in continuity mode: participants [alice, bob], version 1, agreement_id vid(F1). Outer VALID, UNDER_DISCUSSION; the candidate is PENDING with inner INDETERMINATE E_UNSUPPORTED_SPEC, unadmitted [], amends_origin false.",
		inv(), s.bytes([]nev{e1, e2, e3}, ags(c.f1Bundle)),
		s.expect("", outcome{state: stDiscussion, members: ab, heads: []nev{e3}, cands: []candExp{f1Cand(pending)}}))
	e4r := s.reject("alice", tm(14), e3, "warded/0.7 consents are not carried forward", e3)
	add("cont-proposed-f1-original-bundle-rejected", "valid", "F1",
		"RFC-0005 §10.2 rule 4, §9.8.1: cont-proposed-f1-original-bundle plus alice's rejection of e3. alice is a participant of F1, read from its bytes in continuity mode, so the candidate is REJECTED although its run halts. Outer VALID, NO_AGREEMENT.",
		inv(), s.bytes([]nev{e1, e2, e3, e4r}, ags(c.f1Bundle)),
		s.expect("", outcome{state: stNoAgree, members: ab, heads: []nev{e4r}, cands: []candExp{f1Cand(rejected, "alice")}}))

	// The proposal of the carry-forward under a genesis whose origin lists
	// F1.
	so := g.scenario(g.contGenesis("origin f1", fx.F1.aid))
	o1 := so.join("alice", tm(11), nil)
	o2 := so.join("bob", tm(12), nil)
	o3 := so.propose("bob", tm(13), c.cfID, nil, o1, o2)
	add("cont-proposed-carry-forward-origin", "valid", "F1",
		"RFC-0005 §12.4, §10.1: a genesis whose origin lists vid(F1), the agreement_id of the warded/0.7 fixture F1; alice and bob join; bob proposes CF, the warded/0.8 carry-forward of F1 (cont-carry-forward-f1), fully consented. Outer VALID, RESOLVED; CF ACCEPTED with inner VALID, version 2, agreement_id vid(F1), amends_origin true (its agreement_id is listed in origin): a carry-forward amends an origin agreement minted under an earlier value.",
		inv("NEG-006"), so.bytes([]nev{o1, o2, o3}, ags(c.cfBundle)),
		so.expect("", outcome{state: stResolved, members: ab, heads: []nev{o3}, cands: []candExp{
			g.cand(candSpec{v: c.cfID, props: []nev{o3}, participants: ab, status: accepted, result: cfValid, version: 2, aid: fx.F1.aid, amendsOrigin: true})}}))
	o2x := g.signEvent("bob", set(o2.payload, "spec", S(fixturesSpec)))
	o3x := so.propose("bob", tm(13), c.cfID, nil, o1, o2x)
	add("cont-event-spec-0-7", "invalid", "",
		`RFC-0005 §4, V1, RFC-0004 §4.1: cont-proposed-carry-forward-origin with bob's join labelled "warded/0.7" (re-signed, and e3 citing it). Continuity covers agreements only: negotiation events are re-issued. INVALID E_SCHEMA.`,
		inv(), so.bytes([]nev{o1, o2x, o3x}, ags(c.cfBundle)), expNegInvalid("E_SCHEMA"))

	// A conflict declared over F1 and F4.
	sc := g.scenario(g.contGenesis("conflict"))
	c1 := sc.join("alice", tm(11), nil)
	c2 := sc.join("bob", tm(12), nil)
	key := sortedIDs([]string{fx.F1.vid, fx.F4.vid})
	c3 := sc.declare("bob", tm(13), key, "F4 sets an exception that F1 does not allow", c1, c2)
	subjects := func(laterF1 ...string) []subjectExp {
		return []subjectExp{subject(fx.F1.vid, fx.F1.aid, laterF1...), subject(fx.F4.vid, fx.F4.aid)}
	}
	unresolved := g.conflict(conflictSpec{versions: key, subjects: subjects(), decls: []nev{c3}, affected: ab, status: "UNRESOLVED"})
	add("cont-conflict-f1-f4", "valid", "F1",
		"RFC-0005 O5, §9.8.1, §10.4.2: alice and bob join; bob declares a conflict over vid(F1) and vid(F4), both warded/0.7 version 1 agreements, embedded in warded/0.7 bundles. Structure reads them in continuity mode: subjects with agreement_id vid(F1) and vid(F4); affected [alice, bob]; no resolution. Outer VALID, OPEN (no candidate); the conflict UNRESOLVED.",
		inv(), sc.bytes([]nev{c1, c2, c3}, ags(c.f1Bundle, f4Bundle)),
		sc.expect("", outcome{state: stOpen, members: ab, heads: []nev{c3}, conflicts: []conflictExp{unresolved}}))
	resA := g.resolutionAgr("continuity f1 f4", ab, agreement.Resolution{Versions: key, Outcome: agreement.OutcomeException}, nil).Value()
	resID := vid(resA)
	c4 := sc.propose("alice", tm(14), resID, nil, c3)
	add("cont-conflict-f1-f4-resolved", "valid", "F1",
		`RFC-0005 §10.4.2, §10.4.3: cont-conflict-f1-f4 plus alice's proposal of Vres, a warded/0.8 version 1 between alice and bob whose resolves names the key [vid(F1), vid(F4)] with outcome "exception", fully consented. Outer VALID, RESOLVED; Vres ACCEPTED; the conflict RESOLVED by Vres (missing_affected [], missing_instruments [], effective true).`,
		inv("AN-004", "AN-005"), sc.bytes([]nev{c1, c2, c3, c4}, ags(c.f1Bundle, f4Bundle, g.fullBundle(resA))),
		sc.expect("", outcome{state: stResolved, members: ab, heads: []nev{c4}, cands: []candExp{
			g.cand(candSpec{v: resID, props: []nev{c4}, participants: ab, status: accepted, result: rp(expValid(resID, "WITHIN_VALIDITY"))})},
			conflicts: []conflictExp{g.conflict(conflictSpec{versions: key, subjects: subjects(), decls: []nev{c3}, affected: ab,
				resolutions: []resolutionExp{g.resolution(resID, agreement.OutcomeException, []string{}, []string{}, true)}, status: "RESOLVED"})}}))
	amA := g.resolutionAgr("continuity f1 f4 amendment", ab, agreement.Resolution{Versions: key, Outcome: agreement.OutcomeAmendment, Instruments: []string{c.cfID}}, nil).Value()
	amID := vid(amA)
	m4 := sc.propose("bob", tm(14), c.cfID, nil, c3)
	m5 := sc.propose("alice", tm(15), amID, nil, m4)
	add("cont-conflict-f1-f4-amendment", "valid", "F1",
		`RFC-0005 §10.4.2, §10.4.3: cont-conflict-f1-f4 plus bob's proposal of CF (the warded/0.8 carry-forward of F1) and alice's proposal of Vam, a warded/0.8 version 1 between alice and bob whose resolves names the key with outcome "amendment" and instruments [vid(CF)]; both fully consented. CF is in force and its lineage [vid(F1)] contains an element of the key. Outer VALID, RESOLVED; CF and Vam ACCEPTED; F1's later_versions [vid(CF)]; the conflict RESOLVED by Vam (effective true).`,
		inv("AN-004", "AN-005", "AN-006"), sc.bytes([]nev{c1, c2, c3, m4, m5}, ags(c.f1Bundle, f4Bundle, c.cfBundle, g.fullBundle(amA))),
		sc.expect("", outcome{state: stResolved, members: ab, heads: []nev{m5}, cands: []candExp{
			g.cand(candSpec{v: c.cfID, props: []nev{m4}, participants: ab, status: accepted, result: cfValid, version: 2, aid: fx.F1.aid}),
			g.cand(candSpec{v: amID, props: []nev{m5}, participants: ab, status: accepted, result: rp(expValid(amID, "WITHIN_VALIDITY"))})},
			conflicts: []conflictExp{g.conflict(conflictSpec{versions: key, subjects: subjects(c.cfID), decls: []nev{c3}, affected: ab,
				resolutions: []resolutionExp{g.resolution(amID, agreement.OutcomeAmendment, []string{}, []string{}, true)}, status: "RESOLVED"})}}))
	r07 := set(g.resolutionAgr("continuity f1 f4 warded/0.7", ab, agreement.Resolution{Versions: key, Outcome: agreement.OutcomeException}, nil).Value(), "spec", S(fixturesSpec))
	r07ID := vid(r07)
	r4 := sc.propose("alice", tm(14), r07ID, nil, c3)
	add("cont-conflict-resolution-0-7", "valid", "F1",
		`RFC-0005 §10.4.2 (resolutions read resolves of the current value only), §9.8.1: cont-conflict-f1-f4 plus alice's proposal of R07, a warded/0.7 version 1 between alice and bob whose resolves names the key with outcome "exception", in its warded/0.7 bundle (both consents). R07's run halts at RFC-0004 B1; its participants are set (continuity mode) but its resolves is not read, so it is not a resolution of the conflict. Outer VALID, UNDER_DISCUSSION; R07 PENDING, version 1, agreement_id vid(R07); the conflict UNRESOLVED with resolutions [].`,
		inv("AN-005"), sc.bytes([]nev{c1, c2, c3, r4}, ags(c.f1Bundle, f4Bundle, g.bundle07(r07))),
		sc.expect("", outcome{state: stDiscussion, members: ab, heads: []nev{r4}, cands: []candExp{
			g.cand(candSpec{v: r07ID, props: []nev{r4}, participants: ab, status: pending, result: halted})},
			conflicts: []conflictExp{unresolved}}))

	// A warded/0.7 candidate over a warded/0.8 lineage element.
	sl := g.scenario(g.contGenesis("label order"))
	l1 := sl.join("alice", tm(11), nil)
	l2 := sl.join("bob", tm(12), nil)
	w1A := g.twoParty()
	w1A.Nonce = nonce("two-party continuity negotiation regression")
	w1 := w1A.Value()
	w2 := set(carry(w1, "negotiation regression v2"), "spec", S(fixturesSpec))
	w2ID := vid(w2)
	var cs07 []canonical.Value
	for _, p := range []struct{ name, role string }{{"alice", "resource-owner"}, {"bob", "counterparty"}} {
		cs07 = append(cs07, g.signAs(set(g.vpayload(w2, []canonical.Value{w1}, p.name, p.role), "spec", S(fixturesSpec)), p.name))
	}
	w2Bundle := set(versionBundle(w2, []canonical.Value{w1}, cs07...), "spec", S(fixturesSpec))
	l3 := sl.propose("bob", tm(13), w2ID, nil, l1, l2)
	add("cont-proposed-0-7-over-0-8", "valid", "",
		"RFC-0005 §9.8.1, RFC-0004 A7.2 (final rank check): bob proposes W2, a version 2 labelled warded/0.7 over a lineage element W1 labelled warded/0.8, in a warded/0.7 bundle. Its run halts at RFC-0004 B1. Structure: participants [alice, bob] and version 2 (A1–A5 pass in continuity mode), but rank(W1) = 1 > rank(W2) = 0, so A7 fails and agreement_id is null. Outer VALID, UNDER_DISCUSSION; the candidate PENDING.",
		inv(), sl.bytes([]nev{l1, l2, l3}, ags(w2Bundle)),
		sl.expect("", outcome{state: stDiscussion, members: ab, heads: []nev{l3}, cands: []candExp{
			g.cand(candSpec{v: w2ID, props: []nev{l3}, participants: ab, status: pending, result: halted, version: 2, noAID: true})}}))

	// A subject below the floor of the continuity set.
	sb := g.scenario(g.contGenesis("below floor"))
	b1 := sb.join("alice", tm(11), nil)
	b2 := sb.join("bob", tm(12), nil)
	x06A := g.twoParty()
	x06A.Nonce = nonce("two-party continuity warded/0.6 subject")
	x06 := g.respecBundle(x06A, "warded/0.6")
	x06Agr, _ := x06.Get("agreement")
	x06ID := vid(x06Agr)
	bkey := sortedIDs([]string{fx.F1.vid, x06ID})
	b3 := sb.declare("bob", tm(13), bkey, "the warded/0.6 agreement conflicts with F1", b1, b2)
	add("cont-conflict-subject-0-6", "valid", "F1",
		`RFC-0005 O5, §9.8.1, RFC-0004 §4.1: bob declares a conflict over vid(F1) and the vid of a warded/0.6 agreement (embedded in its warded/0.6 bundle). "warded/0.6" is below the continuity set: that subject's Structure is null (agreement_id null), so affected is null and the conflict can never be RESOLVED; F1's subject has agreement_id vid(F1). Outer VALID, OPEN; the conflict UNRESOLVED.`,
		inv(), sb.bytes([]nev{b1, b2, b3}, ags(c.f1Bundle, x06)),
		sb.expect("", outcome{state: stOpen, members: ab, heads: []nev{b3}, conflicts: []conflictExp{
			g.conflict(conflictSpec{versions: bkey, subjects: []subjectExp{subject(fx.F1.vid, fx.F1.aid), subject(x06ID, "")}, decls: []nev{b3}, status: "UNRESOLVED"})}}))

	// A whole warded/0.7 negotiation record.
	s07 := g.scenario(set(g.contGenesis("record warded/0.7"), "spec", S(fixturesSpec)))
	re := func(e nev) nev { return g.signEvent(e.actor, set(e.payload, "spec", S(fixturesSpec))) }
	r1 := re(s07.join("alice", tm(11), nil))
	r2 := re(s07.join("bob", tm(12), nil))
	r3 := re(s07.propose("bob", tm(13), fx.F1.vid, nil, r1, r2))
	add("cont-negotiation-warded-0-7", "indeterminate", "",
		"RFC-0005 B1, RFC-0004 §4.1: a whole warded/0.7 negotiation record (genesis, events and bundle labelled warded/0.7; bob proposes F1, embedded in its warded/0.7 bundle). Continuity covers agreements only: the record halts at B1 and is reproduced with the warded/0.7 verifier. INDETERMINATE E_UNSUPPORTED_SPEC; negotiation_id and everything else null.",
		inv(), pretty(set(s07.value([]nev{r1, r2, r3}, ags(c.f1Bundle)), "spec", S(fixturesSpec))), expNegHalt("E_UNSUPPORTED_SPEC", ""))

	// A self-dependent warded/0.7 version 2 of F1 as a candidate and a
	// subject: the self-dependency check of RFC-0004 A7.5 reads depends_on
	// only from a warded/0.8 agreement, since an earlier-labelled one
	// contributes structure only (RFC-0004 §4.1; ADR-0011, clarification
	// 1). negotiation/184-amendment-self-dependency is the warded/0.8 case.
	selfDep := func(name, what string, d agreement.Dependency) {
		e := canonical.Object(canonical.M("agreement", S(d.Agreement)))
		if d.Version != "" {
			e.Set("version", S(d.Version))
		}
		x := set(set(carry(fx.F1.value, name), "spec", S(fixturesSpec)), "depends_on", canonical.Array(e))
		xID := vid(x)
		var xcs []canonical.Value
		for _, p := range []struct{ name, role string }{{"alice", "resource-owner"}, {"bob", "counterparty"}} {
			xcs = append(xcs, g.signAs(set(g.vpayload(x, []canonical.Value{fx.F1.value}, p.name, p.role), "spec", S(fixturesSpec)), p.name))
		}
		xBundle := set(versionBundle(x, []canonical.Value{fx.F1.value}, xcs...), "spec", S(fixturesSpec))
		sd := g.scenario(g.contGenesis(name))
		d1 := sd.join("alice", tm(11), nil)
		d2 := sd.join("bob", tm(12), nil)
		d3 := sd.propose("bob", tm(13), xID, nil, d1, d2)
		dkey := sortedIDs([]string{fx.F1.vid, xID})
		d4 := sd.declare("alice", tm(14), dkey, "X declares a dependency on the agreement it amends", d3)
		add(name, "valid", "F1",
			fmt.Sprintf("RFC-0004 §4.1, A7.5, RFC-0005 §9.8.1, §10.1, §10.4.2: alice and bob join; bob proposes X, a version 2 of F1 labelled warded/0.7 (base vid(F1)) whose depends_on %s, in its warded/0.7 bundle with lineage [F1] and both consents; alice declares a conflict over vid(F1) and vid(X), F1 embedded in its original warded/0.7 bundle. X's run halts at RFC-0004 B1. The depends_on of an earlier-labelled agreement has no effect: the self-dependency check of A7.5 reads depends_on only from a warded/0.8 agreement (negotiation/184-amendment-self-dependency is the warded/0.8 case, agreement_id null). Structure(X): participants [alice, bob], version 2, lineage [vid(F1)], agreement_id vid(F1) = %s. Outer VALID, UNDER_DISCUSSION; X PENDING with inner INDETERMINATE E_UNSUPPORTED_SPEC, amends_origin false; the conflict's subjects F1 (agreement_id vid(F1), later_versions [vid(X)]) and X (agreement_id vid(F1), later_versions []), affected [alice, bob], resolutions [], UNRESOLVED.", what, fx.F1.aid),
			inv("AN-002"), sd.bytes([]nev{d1, d2, d3, d4}, ags(c.f1Bundle, xBundle)),
			sd.expect("", outcome{state: stDiscussion, members: ab, heads: []nev{d4}, cands: []candExp{
				g.cand(candSpec{v: xID, props: []nev{d3}, participants: ab, status: pending, result: halted, version: 2, aid: fx.F1.aid})},
				conflicts: []conflictExp{g.conflict(conflictSpec{versions: dkey,
					subjects: []subjectExp{subject(fx.F1.vid, fx.F1.aid, xID), subject(xID, fx.F1.aid)},
					decls:    []nev{d4}, affected: ab, status: "UNRESOLVED"})}}))
	}
	selfDep("cont-proposed-0-7-depends-on-own-agreement", "names its own agreement_id, vid(F1)", agreement.Dependency{Agreement: fx.F1.aid})
	selfDep("cont-proposed-0-7-depends-on-lineage-version", "names F4 but pins version vid(F1), an element of its own lineage", agreement.Dependency{Agreement: fx.F4.aid, Version: fx.F1.vid})
	return vs
}

// continuity adds the request vectors of agreement continuity
// (testvectors/README.md, "Required coverage for M6 continuity"): requests
// bound to a carry-forward and to a warded/0.7 version (RFC-0007 §3, QA).
// Expected results are written by hand from RFC-0007 §8–§9 and RFC-0004.
func (r *reqBuilder) continuity() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	fx := g.fx
	c := g.cont()
	bind := func(label, v string) (link, canonical.Value, request.Request) {
		l, st := r.one("alice", label, func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{v}, []string{r.bob} })
		return l, st, r.req(func(q *request.Request) { q.Authority = l.id; q.Agreement = v })
	}
	bundle := func(l link, st canonical.Value, q request.Request, agr canonical.Value) []byte {
		s := r.with(q)
		s.dels, s.stats, s.agr = vals(l.env), vals(st), vp(agr)
		return s.bytes()
	}
	counted := func(l link, q request.Request) reqExpected {
		return reqOf(q.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("fresh", []string{l.id}, times(rqNB))
	}
	r.add("bundle-spec-0-7", "indeterminate",
		`RFC-0007 QB1, §3: the baseline bundle with bundle spec "warded/0.7" (the previous version: the continuity set of RFC-0004 §4.1 covers agreements, not request bundles) halts with E_UNSUPPORTED_SPEC.`,
		inv(), pretty(set(r.base.value(), "spec", S(fixturesSpec))), expReqHalt())
	cl, cst, cq := bind("continuity CF", c.cfID)
	r.add("cont-bound-carry-forward", "valid",
		"RFC-0007 QA, §3, RFC-0004 §4.1: the bound baseline for CF, the warded/0.8 carry-forward of the warded/0.7 fixture F1: the leaf adds agreements [vid(CF)] and counterparties [bob]; the request names vid(CF); the bundle embeds CF's bundle, whose lineage element F1 is labelled warded/0.7 (the only member of the embedded bundle that may carry a value of the continuity set). VALID; agreement {VALID, null, vid(CF), WITHIN_VALIDITY}.",
		inv("NEG-002", "NEG-005"), bundle(cl, cst, cq, c.cfBundle), counted(cl, cq).bound(summary("VALID", "", c.cfID, "WITHIN_VALIDITY")))
	fl, fst, fq := bind("continuity F1", fx.F1.vid)
	r.add("cont-bound-f1-original-bundle", "indeterminate",
		"RFC-0007 QA step 4, RFC-0004 §4.1: the leaf and the request name vid(F1), the warded/0.7 version, and the bundle embeds F1's original warded/0.7 bundle; its run halts at RFC-0004 B1. A request bound to a warded/0.7 version is never confirmed: bind to its carry-forward. INDETERMINATE E_AGREEMENT_UNCONFIRMED; agreement {INDETERMINATE, E_UNSUPPORTED_SPEC, null, null}.",
		inv("NEG-002"), bundle(fl, fst, fq, c.f1Bundle), counted(fl, fq).indet("E_AGREEMENT_UNCONFIRMED").bound(summary("INDETERMINATE", "E_UNSUPPORTED_SPEC", "", "")))
	r.add("cont-bound-f1-carry-forward-embedded", "adversarial",
		"RFC-0007 QA step 5: the leaf and the request name vid(F1), but the bundle embeds CF's bundle (VALID, version_id vid(CF), agreement_id vid(F1)). The request binds an exact version: a carry-forward is another version. INVALID E_AGREEMENT.",
		inv("NEG-002"), bundle(fl, fst, fq, c.cfBundle), expReqInvalid("E_AGREEMENT"))
	r.add("cont-request-spec-0-7", "invalid",
		`RFC-0007 Q1, §3, RFC-0004 §4.1: the baseline request labelled "warded/0.7" (re-signed) inside a warded/0.8 request bundle. Continuity covers agreements only: requests are re-issued. INVALID E_SCHEMA.`,
		inv(), r.withP(set(r.p, "spec", S(fixturesSpec))).bytes(), expReqInvalid("E_SCHEMA"))
	// A whole warded/0.7 request bundle: the request, its resource
	// delegation and status, and the bundle labelled warded/0.7.
	d07P := set(r.sh.res.d.Value(), "spec", S(fixturesSpec))
	d07ID := authority.DelegationID(d07P)
	st07 := authority.SignStatus(set(authority.Status{Issuer: r.alice, IssuedAt: rqNB, Active: []string{d07ID}}.Value(), "spec", S(fixturesSpec)), g.actors["alice"].sk)
	q07 := set(r.req(func(q *request.Request) { q.Authority = d07ID }).Value(), "spec", S(fixturesSpec))
	s07 := r.base
	s07.env, s07.dels, s07.stats = g.signReq(q07, "agent-a"), vals(authority.SignDelegation(d07P, g.actors["alice"].sk)), vals(st07)
	r.add("cont-request-bundle-warded-0-7", "indeterminate",
		"RFC-0007 QB1, §3, RFC-0004 §4.1: a whole warded/0.7 request bundle (the baseline with its request, resource delegation, status and bundle labelled warded/0.7, each re-signed). It halts at QB1 and is reproduced with the warded/0.7 verifier. INDETERMINATE E_UNSUPPORTED_SPEC: every field null except key_revocation unsupported.",
		inv(), pretty(set(s07.value(), "spec", S(fixturesSpec))), expReqHalt())
}
