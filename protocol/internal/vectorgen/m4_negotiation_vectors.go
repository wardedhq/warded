// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"fmt"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/negotiation"
)

// Conflict statuses (RFC-0005 §10.4.2).
const (
	cResolved   = "RESOLVED"
	cUnresolved = "UNRESOLVED"
)

// m4Roles are the roles of the test identities in the M4 resolution
// agreements and amendments.
var m4Roles = map[string]string{
	"alice": "resource-owner", "agent-a": "agent", "bob": "counterparty", "charlie": "participant", "dave": "participant",
}

// resolutionAgr is a version 1 resolution agreement (RFC-0004 §10.4,
// RFC-0005 §19 step 11) among the named identities, in that order,
// carrying res, labelled so that distinct resolutions can be built.
func (g *gen) resolutionAgr(label string, names []string, res agreement.Resolution, origin []string) agreement.Agreement {
	ps := make([]agreement.Participant, len(names))
	for i, n := range names {
		ps[i] = agreement.Participant{Actor: g.did(n), Role: m4Roles[n]}
	}
	return agreement.Agreement{
		Version:      1,
		Nonce:        nonce("resolution " + label),
		CreatedAt:    "2026-12-08T09:21:00Z",
		Title:        "Resolution of a declared conflict",
		Intent:       "A limited exception that reconciles the conflicting versions.",
		Participants: ps,
		Commitments: []agreement.Commitment{
			{ID: "x1", By: g.did("bob"), Text: "For slots proposed under AGR-002, Bob answers within 3 business days."},
		},
		ConsentRule: agreement.RuleUnanimous,
		Validity:    &agreement.Validity{NotBefore: notBefore, NotAfter: notAfter},
		Origin:      origin,
		Resolves:    &res,
	}
}

// m4NegotiationVectors returns the M4 negotiation vectors
// (testvectors/README.md, "Required coverage for M4": conflicts, amendment
// candidates and their permutation twins). They extend the M3 scenario,
// rebuilt here with the same bytes (RFC-0005 §19 steps 1–9), with steps
// 10–11. Every expected result is written by hand from RFC-0005 §9.7–§10.4,
// §12.4 and RFC-0004; only identifiers are computed and lists are put in
// the byte order RFC-0005 §4 defines. They are appended after every M3
// vector, so that the numbering of the M3 vectors is unchanged.
func (g *gen) m4NegotiationVectors() []negVector {
	var vs []negVector
	add := func(name, category, desc string, inv []string, bundle []byte, exp negExpected) {
		vs = append(vs, negVector{name: name, desc: desc, category: category, invariants: inv, at: verifyAt, bundle: bundle, exp: exp})
	}
	inv := func(ids ...string) []string { return ids }
	ags := func(b ...canonical.Value) []canonical.Value { return append([]canonical.Value{}, b...) }
	ab := []string{"alice", "bob"}
	abc := []string{"alice", "bob", "charlie"}
	four := []string{"alice", "agent-a", "bob", "charlie"}
	agr1Actors := []string{"alice", "agent-a", "bob"}

	// The M3 scenario (RFC-0005 §19 steps 1–9), the same bytes as in
	// negotiationVectors.
	a1 := g.agr001().Value()
	v1 := agreement.VersionID(a1)
	b1 := g.fullBundle(a1)
	a2 := g.agr002(v1).Value()
	v2 := agreement.VersionID(a2)
	b2full := g.fullBundle(a2)
	a3 := g.agr003(v1, "partial").Value()
	v3 := agreement.VersionID(a3)
	b3full := g.fullBundle(a3)
	v2Valid := rp(expValid(v2, "WITHIN_VALIDITY"))
	v3Valid := rp(expValid(v3, "WITHIN_VALIDITY"))
	s := g.scenario(g.mvpGenesis(v1).Value())
	mvp := s.mvpEvents(v2)
	e3, e5 := mvp[2], mvp[4]
	plus := func(extra ...nev) []nev { return append(append([]nev{}, mvp...), extra...) }
	v2Cand := g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, status: accepted, result: v2Valid})

	// ------------------------------------------------------------------
	// Step 10: bob declares [V1, V2] (RFC-0005 §19 step 10).
	// ------------------------------------------------------------------
	key := sortedIDs([]string{v1, v2})
	e6 := s.declare("bob", tm(20), key, "sha256:"+hexOf("bob private conflict note"), e5)
	// keyConflict is the conflict on [V1, V2] with both subjects present
	// (V1 = AGR-001, V2 = AGR-002, no later version), affected the four
	// actors.
	keyConflict := func(decls []nev, status string, res ...resolutionExp) conflictExp {
		return g.conflict(conflictSpec{versions: key, subjects: []subjectExp{subject(v1, v1), subject(v2, v2)}, decls: decls,
			affected: four, resolutions: res, status: status})
	}
	step10 := s.expect("", outcome{state: stResolved, members: abc, heads: []nev{e6}, cands: []candExp{v2Cand},
		conflicts: []conflictExp{keyConflict([]nev{e6}, cUnresolved)}})
	add("conflict-step10-declared", "valid",
		"RFC-0005 §19 step 10, §10.4: the MVP, then e6 = declare-conflict(bob, versions [V1, V2] (sorted), reason a hashref of a private note, prev [e5]), with AGR-001's bundle embedded besides V2's. e6 is admitted (bob is a member); V1 is a subject, not a candidate, and is not verified. One conflict: subjects V1 and V2 (each its own agreement_id, later_versions []), declarations [e6], declared_by [bob], affected the did:keys of alice, agent-a, bob and charlie (sorted), resolutions [], UNRESOLVED. V2 stays ACCEPTED and the state RESOLVED; the standalone results of V1 (agr-001-negotiation-origin) and V2 are those of the M3 vectors.",
		inv("AN-005", "NEG-006", "NEG-007", "NEG-008", "NEG-011"), s.bytes(plus(e6), ags(b2full, b1)), step10)

	// ------------------------------------------------------------------
	// Step 11: the resolution Vres (RFC-0005 §19 step 11).
	// ------------------------------------------------------------------
	resKey := agreement.Resolution{Versions: key, Outcome: agreement.OutcomeException}
	vres := g.resolutionAgr("vres", four, resKey, key).Value()
	vresID := agreement.VersionID(vres)
	bres := g.fullBundle(vres)
	e7 := s.propose("alice", tm(21), vresID, nil, e6)
	e8 := s.invite("alice", tm(22), "agent-a", e7, e7)
	e9 := s.join("agent-a", tm(23), &e8, e8)
	step11 := plus(e6, e7, e8, e9)
	vresValid := rp(expValid(vresID, "WITHIN_VALIDITY"))
	vresCand := func(status string, result *expected, props []nev, unadmitted []string, rejectedBy ...string) candExp {
		return g.cand(candSpec{v: vresID, props: props, participants: four, unadmitted: unadmitted, rejectedBy: rejectedBy, status: status, result: result})
	}
	effective := g.resolution(vresID, agreement.OutcomeException, []string{}, nil, true)
	ineffective := g.resolution(vresID, agreement.OutcomeException, []string{}, nil, false)
	approval := s.expect("", outcome{state: stResolved, members: four, heads: []nev{e9},
		cands:     []candExp{v2Cand, vresCand(accepted, vresValid, []nev{e7}, nil)},
		conflicts: []conflictExp{keyConflict([]nev{e6}, cResolved, effective)}})
	add("conflict-step11-approval", "valid",
		"RFC-0005 §19 step 11 (approval), §10.4.3: after step 10, alice proposes Vres (e7; participants alice, agent-a, bob, charlie; resolves {versions [V1, V2], outcome exception}; origin [V1, V2]), invites agent-a on it (e8), and agent-a joins (e9); all four consents to Vres are self-signed. Vres ACCEPTED; its resolution entry has missing_affected [], missing_instruments [], effective true; the conflict is RESOLVED; state RESOLVED.",
		inv("AN-004", "AN-005", "NEG-011"), s.bytes(step11, ags(b2full, b1, bres)), approval)

	cl := g.scopedLink("charlie", "agent-c", "participant", "vres charlie", []string{vresID})
	bresDeleg := agreement.BundleWith(vres,
		vals(g.consent(vres, "alice", "resource-owner"), g.consent(vres, "agent-a", "agent"), g.consent(vres, "bob", "counterparty"),
			g.dconsent(vres, "charlie", "participant", "agent-c", cl.link.id)),
		vals(cl.link.env), vals(cl.status))
	add("conflict-step11-approval-delegated", "valid",
		"RFC-0005 §19 step 11 (approval), RFC-0003 §7.3: as conflict-step11-approval, but charlie's consent to Vres is given by agent-c (a party to nothing) under a one-link chain issued by charlie, scoped agreements [Vres] (the exact version of a resolution agreement), roles [participant], with a fresh status. Vres VALID with charlie's authority entry, ACCEPTED; effective true; the conflict RESOLVED.",
		inv("AN-004", "NEG-003", "NEG-005"), s.bytes(step11, ags(b2full, b1, bresDeleg)),
		s.expect("", outcome{state: stResolved, members: four, heads: []nev{e9},
			cands:     []candExp{v2Cand, vresCand(accepted, rp(withAuth(expValid(vresID, "WITHIN_VALIDITY"), "fresh", cl.entry)), []nev{e7}, nil)},
			conflicts: []conflictExp{keyConflict([]nev{e6}, cResolved, effective)}}))

	rejA := s.reject("agent-a", tm(24), e7, "", e9)
	bresNoA := agreement.Bundle(vres, g.consent(vres, "alice", "resource-owner"), g.consent(vres, "bob", "counterparty"), g.consent(vres, "charlie", "participant"))
	add("conflict-step11-rejection", "valid",
		"RFC-0005 §19 step 11 (rejection), §10.2 rule 4: agent-a rejects Vres (a reject of e7) and does not consent; Vres's bundle holds the consents of alice, bob and charlie. Vres REJECTED (inner INDETERMINATE E_CONSENT_MISSING, missing [agent-a]); its resolution entry has effective false; the conflict stays UNRESOLVED, an explicit unresolved outcome in a VALID record; V2 ACCEPTED, state RESOLVED.",
		inv("AN-005", "NEG-011"), s.bytes(plus(e6, e7, e8, e9, rejA), ags(b2full, b1, bresNoA)),
		s.expect("", outcome{state: stResolved, members: four, heads: []nev{rejA},
			cands:     []candExp{v2Cand, vresCand(rejected, rp(expIndet("E_CONSENT_MISSING", vresID, []string{g.did("agent-a")})), []nev{e7}, nil, "agent-a")},
			conflicts: []conflictExp{keyConflict([]nev{e6}, cUnresolved, ineffective)}}))
	add("conflict-step11-reject-and-consent", "adversarial",
		"RFC-0005 §19 step 11 (twins), §10.2, §10.4.3: agent-a rejects Vres and also consents to it (all four consents present). Vres ACCEPTED with rejected_by [agent-a] (ACCEPTED dominates; effectiveness reads consents, never rejections); effective true; the conflict RESOLVED.",
		inv("AN-004", "NEG-011"), s.bytes(plus(e6, e7, e8, e9, rejA), ags(b2full, b1, bres)),
		s.expect("", outcome{state: stResolved, members: four, heads: []nev{rejA},
			cands:     []candExp{v2Cand, vresCand(accepted, vresValid, []nev{e7}, nil, "agent-a")},
			conflicts: []conflictExp{keyConflict([]nev{e6}, cResolved, effective)}}))

	invD := s.invite("alice", tm(24), "dave", e7, e9)
	joinD := s.join("dave", tm(25), &invD, invD)
	rejD := s.reject("dave", tm(26), e7, "", joinD)
	add("conflict-step11-reject-by-non-participant", "adversarial",
		"RFC-0005 §19 step 11 (twins), §10.2 rule 4, §10.4.3: after the approval, alice invites dave on the proposal of Vres (e7), dave joins and rejects e7; dave is a member but not a participant of Vres. rejected_by [dave]; Vres stays ACCEPTED and the conflict RESOLVED.",
		inv("NEG-007", "NEG-011"), s.bytes(plus(e6, e7, e8, e9, invD, joinD, rejD), ags(b2full, b1, bres)),
		s.expect("", outcome{state: stResolved, members: []string{"alice", "agent-a", "bob", "charlie", "dave"}, heads: []nev{rejD},
			cands:     []candExp{v2Cand, vresCand(accepted, vresValid, []nev{e7}, nil, "dave")},
			conflicts: []conflictExp{keyConflict([]nev{e6}, cResolved, effective)}}))

	vab := g.resolutionAgr("vab", ab, resKey, key).Value()
	vabID := agreement.VersionID(vab)
	pab := s.propose("alice", tm(21), vabID, nil, e6)
	add("conflict-unilateral-resolution", "adversarial",
		"RFC-0005 §19 step 11 (twins), §10.4.3: alice proposes Vab, a resolution of [V1, V2] (outcome exception) among alice and bob only, fully consented. Vab ACCEPTED as an agreement, but its resolution entry has missing_affected the did:keys of agent-a and charlie (sorted) and effective false: no conflict is resolved unilaterally; UNRESOLVED.",
		inv("AN-004", "AN-005", "NEG-011"), s.bytes(plus(e6, pab), ags(b2full, b1, g.fullBundle(vab))),
		s.expect("", outcome{state: stResolved, members: abc, heads: []nev{pab},
			cands: []candExp{v2Cand, g.cand(candSpec{v: vabID, props: []nev{pab}, participants: ab, status: accepted, result: rp(expValid(vabID, "WITHIN_VALIDITY"))})},
			conflicts: []conflictExp{keyConflict([]nev{e6}, cUnresolved,
				g.resolution(vabID, agreement.OutcomeException, []string{"agent-a", "charlie"}, nil, false))}}))

	add("conflict-resolution-unattributed", "valid",
		"RFC-0005 §10.4.3 (joining is not required): Vres proposed (e7) and fully consented, but agent-a is never invited and never joins. Vres UNATTRIBUTED (unadmitted [agent-a]), yet its resolution entry has effective true (an RFC-0004 consent is what Decision C requires); the conflict RESOLVED; state PARTIALLY_RESOLVED.",
		inv("AN-004", "AN-005"), s.bytes(plus(e6, e7), ags(b2full, b1, bres)),
		s.expect("", outcome{state: stPartial, members: abc, heads: []nev{e7},
			cands:     []candExp{v2Cand, vresCand(unattributed, vresValid, []nev{e7}, []string{"agent-a"})},
			conflicts: []conflictExp{keyConflict([]nev{e6}, cResolved, effective)}}))

	cp := g.link(authority.Delegation{
		Issuer: g.did("charlie"), Audience: g.did("agent-c"), Nonce: nonce("delegation vres charlie counterparties"),
		Actions: []string{authority.ActionConsent}, Roles: []string{"participant"},
		Counterparties: []string{g.did("alice"), g.did("agent-a"), g.did("bob")},
		NotBefore:      dNB, NotAfter: dNA, Check: authority.CheckStatus, MaxAge: dayAge,
	})
	bresCP := agreement.BundleWith(vres,
		vals(g.consent(vres, "alice", "resource-owner"), g.consent(vres, "agent-a", "agent"), g.consent(vres, "bob", "counterparty"),
			g.dconsent(vres, "charlie", "participant", "agent-c", cp.id)),
		vals(cp.env), vals(g.status("charlie", stAt, []string{cp.id}, nil)))
	add("conflict-resolution-delegated-counterparties-only", "adversarial",
		"RFC-0003 §7.3, RFC-0005 §10.4.3: as conflict-step11-approval, but charlie's consent to Vres is given by agent-c under a one-link chain restricted by counterparties [alice, agent-a, bob] only, with a fresh status. Vres carries resolves, so the root needs an agreements caveat listing Vres: inner INVALID E_SCOPE; Vres PENDING (version 1 and agreement_id Vres read from the bytes); effective false; UNRESOLVED; state PARTIALLY_RESOLVED.",
		inv("AN-004", "NEG-003", "NEG-005"), s.bytes(step11, ags(b2full, b1, bresCP)),
		s.expect("", outcome{state: stPartial, members: four, heads: []nev{e9},
			cands:     []candExp{v2Cand, vresCand(pending, rp(expInvalid("E_SCOPE")), []nev{e7}, nil)},
			conflicts: []conflictExp{keyConflict([]nev{e6}, cUnresolved, ineffective)}}))

	// ------------------------------------------------------------------
	// Conflicts, edge cases.
	// ------------------------------------------------------------------
	md := s.declare("mallory", tm(20), key, "", e5)
	add("conflict-declared-by-outsider", "adversarial",
		"RFC-0005 §9.7 (declare-conflict check 1), O3–O5: mallory, not a member, declares [V1, V2] with AGR-001's bundle embedded. The declaration is inert E_NOT_MEMBER and no conflict is reported (conflicts []); V1 is named only by that inert declaration, so its bundle passes O3, is not run and is listed in ignored_agreements; V2 ACCEPTED, RESOLVED.",
		inv("NEG-001", "NEG-008"), s.bytes(plus(md), ags(b2full, b1)),
		s.expect("", outcome{state: stResolved, members: abc, heads: []nev{md}, inert: []inertSpec{{md, "E_NOT_MEMBER"}}, ignored: []string{v1}, cands: []candExp{v2Cand}}))
	mj := s.join("mallory", tm(20), nil, e5)
	md3 := s.declare("mallory", tm(21), sortedIDs([]string{v2, v3}), "", mj)
	add("conflict-subject-named-only-by-inert-declaration", "adversarial",
		"RFC-0005 O3–O5, §8 Member: mallory joins without an invite (inert E_NOT_INVITED), then declares [V2, V3] on top of that join (inert E_NOT_MEMBER: an inert join never makes a member); AGR-003's bundle (V3) is embedded and named by no other event. V3 passes O3 and is listed in ignored_agreements, V2 stays a candidate; conflicts []; RESOLVED.",
		inv("NEG-001"), s.bytes(plus(mj, md3), ags(b2full, b3full)),
		s.expect("", outcome{state: stResolved, members: abc, heads: []nev{md3}, inert: []inertSpec{{mj, "E_NOT_INVITED"}, {md3, "E_NOT_MEMBER"}},
			ignored: []string{v3}, cands: []candExp{v2Cand}}))

	missingExp := s.expect("", outcome{state: stResolved, members: four, heads: []nev{e9},
		cands: []candExp{v2Cand, vresCand(accepted, vresValid, []nev{e7}, nil)},
		conflicts: []conflictExp{g.conflict(conflictSpec{versions: key, subjects: []subjectExp{subject(v1, ""), subject(v2, v2)}, decls: []nev{e6},
			resolutions: []resolutionExp{g.resolution(vresID, agreement.OutcomeException, nil, nil, false)}, status: cUnresolved})}})
	add("conflict-subject-missing", "adversarial",
		"RFC-0005 O5, §10.4.2, §10.4.4: the approval of step 11 (Vres fully consented and in force, its participants including every actor of V1) without AGR-001's bundle, so subject V1 has no element. VALID with error null and no note; subject V1 has agreement_id null; affected null; Vres's missing_affected null and effective false; the conflict UNRESOLVED (never RESOLVED while V1's content is missing); Vres ACCEPTED, state RESOLVED.",
		inv("AN-005", "NEG-008"), s.bytes(step11, ags(b2full, bres)), missingExp)

	wA := g.agr003(v1, "conflict subject a4")
	wA.Commitments = []agreement.Commitment{{ID: "c1", By: g.did("mallory"), Text: "Mallory confirms each proposed slot."}}
	w := wA.Value()
	wID := agreement.VersionID(w)
	keyW := sortedIDs([]string{v2, wID})
	dW := s.declare("bob", tm(20), keyW, "", e5)
	rw := g.resolutionAgr("rw", abc, agreement.Resolution{Versions: keyW, Outcome: agreement.OutcomeException}, nil).Value()
	rwID := agreement.VersionID(rw)
	prw := s.propose("alice", tm(21), rwID, nil, dW)
	add("conflict-subject-fails-a1-a5", "adversarial",
		"RFC-0005 O5, §9.8.1: bob declares [V2, W], where W (embedded as a draft) is an agreement among alice and bob with a commitment by mallory, who is not a participant (it fails RFC-0004 A4); alice proposes Rw, a fully consented resolution of [V2, W] among alice, bob and charlie. VALID, no note; subject W has agreement_id null; affected null; Rw ACCEPTED with missing_affected null and effective false; the conflict UNRESOLVED.",
		inv("AN-005", "NEG-008"), s.bytes(plus(dW, prw), ags(b2full, agreement.Bundle(w), g.fullBundle(rw))),
		s.expect("", outcome{state: stResolved, members: abc, heads: []nev{prw},
			cands: []candExp{v2Cand, g.cand(candSpec{v: rwID, props: []nev{prw}, participants: abc, status: accepted, result: rp(expValid(rwID, "WITHIN_VALIDITY"))})},
			conflicts: []conflictExp{g.conflict(conflictSpec{versions: keyW, subjects: []subjectExp{subject(v2, v2), subject(wID, "")}, decls: []nev{dW},
				resolutions: []resolutionExp{g.resolution(rwID, agreement.OutcomeException, nil, nil, false)}, status: cUnresolved})}}))
	add("conflict-unreferenced-agreement", "adversarial",
		"RFC-0005 O3: step 10 (e6 declares [V1, V2], AGR-001's bundle embedded) plus AGR-003's bundle (V3), named by no propose and no declare-conflict (E_UNREFERENCED_AGREEMENT).",
		inv("NEG-001"), s.bytes(plus(e6), ags(b2full, b1, b3full)), expNegInvalid("E_UNREFERENCED_AGREEMENT"))

	// Schema of declare-conflict (E_SCHEMA): e6 replaced by bob's signed
	// event with payload p.
	schemaDecl := func(name, desc string, p canonical.Value) {
		add(name, "invalid", desc+" (E_SCHEMA).", inv(), s.bytes(plus(g.signEvent("bob", p)), ags(b2full, b1)), expNegInvalid("E_SCHEMA"))
	}
	schemaDecl("schema-declare-conflict-one-version", "RFC-0005 §6.2, V1: e6 with versions [V1] (2–16 version_ids)",
		set(e6.payload, "versions", strVals([]string{v1})))
	schemaDecl("schema-declare-conflict-17-versions", "RFC-0005 §6.2, V1: e6 with 17 versions (V1, V2 and 15 filler version_ids, ascending)",
		set(e6.payload, "versions", strVals(sortedIDs(append([]string{v1, v2}, fillers("conflict version", negotiation.MaxVersions-1)...)))))
	schemaDecl("schema-declare-conflict-unsorted", "RFC-0005 §6.2, V1: e6 with versions in descending byte order",
		set(e6.payload, "versions", strVals([]string{key[1], key[0]})))
	schemaDecl("schema-declare-conflict-duplicate-version", "RFC-0005 §6.2, V1: e6 with versions [V1, V1] (not strictly ascending)",
		set(e6.payload, "versions", strVals([]string{v1, v1})))
	schemaDecl("schema-declare-conflict-reason-1025-bytes", "RFC-0005 §6.2, V1: e6 with a reason of 1025 bytes (1–1024)",
		set(e6.payload, "reason", S(strings.Repeat("r", negotiation.MaxReason+1))))
	schemaDecl("schema-declare-conflict-reason-empty", "RFC-0005 §6.2, V1: e6 with an empty reason (1–1024 bytes when present)",
		set(e6.payload, "reason", S("")))
	schemaDecl("schema-declare-conflict-proposal-member", "RFC-0005 §4, §6.2, V1: e6 carrying proposal (a member of invite, reject and withdraw), naming e3",
		set(e6.payload, "proposal", S(e3.id)))

	e6r := s.declare("bob", tm(20), key, strings.Repeat("r", negotiation.MaxReason), e5)
	add("conflict-reason-1024-bytes", "valid",
		"RFC-0005 §6.2: step 10 with a reason of 1024 bytes (the maximum) instead of a hashref. Accepted: the same conflict as conflict-step10-declared, with this declaration.",
		inv("AN-008"), s.bytes(plus(e6r), ags(b2full, b1)),
		s.expect("", outcome{state: stResolved, members: abc, heads: []nev{e6r}, cands: []candExp{v2Cand},
			conflicts: []conflictExp{keyConflict([]nev{e6r}, cUnresolved)}}))

	key16 := []string{v2}
	agrs16 := ags(b2full)
	subj16 := []subjectExp{subject(v2, v2)}
	for i := 1; len(key16) < negotiation.MaxVersions; i++ {
		d := g.agr003(v1, fmt.Sprintf("conflict key %02d", i)).Value()
		vid := agreement.VersionID(d)
		key16 = append(key16, vid)
		agrs16 = append(agrs16, agreement.Bundle(d))
		subj16 = append(subj16, subject(vid, vid))
	}
	d16 := s.declare("bob", tm(20), key16, "", e5)
	key16Exp := s.expect("", outcome{state: stResolved, members: abc, heads: []nev{d16}, cands: []candExp{v2Cand},
		conflicts: []conflictExp{g.conflict(conflictSpec{versions: key16, subjects: subj16, decls: []nev{d16}, affected: abc, status: cUnresolved})}})
	add("conflict-key-16-versions", "valid",
		"RFC-0005 §6.2, §7.1, §17 (large keys): bob declares a key of 16 versions, V2 and 15 drafts among alice and bob, whose 16 bundles are embedded (the whole budget of agreements; V2, a candidate and a subject, counts once). VALID; one conflict with 16 subjects, affected the did:keys of alice, bob and charlie, resolutions [], UNRESOLVED; V2 ACCEPTED, state RESOLVED.",
		inv(), s.bytes(plus(d16), agrs16), key16Exp)

	// ------------------------------------------------------------------
	// Conflicts, semantics (RFC-0005 §10.4).
	// ------------------------------------------------------------------
	e7a := s.declare("alice", tm(21), key, "sha256:"+hexOf("alice private conflict note"), e6)
	redecl2 := s.expect("", outcome{state: stResolved, members: abc, heads: []nev{e7a}, cands: []candExp{v2Cand},
		conflicts: []conflictExp{keyConflict([]nev{e6, e7a}, cUnresolved)}})
	add("conflict-redeclared-by-second-member", "valid",
		"RFC-0005 §10.4.1: after step 10, alice declares the same key [V1, V2] with another reason. One conflict (declarations with equal keys merge, whoever made them), with two declarations and declared_by the did:keys of alice and bob (sorted); UNRESOLVED.",
		inv("AN-005"), s.bytes(plus(e6, e7a), ags(b2full, b1)), redecl2)
	e7b := s.declare("bob", tm(21), key, "sha256:"+hexOf("bob second conflict note"), e6)
	add("conflict-redeclared-by-same-member", "valid",
		"RFC-0005 §10.4.1–§10.4.2: after step 10, bob declares the same key [V1, V2] again with another reason. One conflict with two declarations and declared_by [bob] (sorted means without duplicates); UNRESOLVED.",
		inv("AN-005"), s.bytes(plus(e6, e7b), ags(b2full, b1)),
		s.expect("", outcome{state: stResolved, members: abc, heads: []nev{e7b}, cands: []candExp{v2Cand},
			conflicts: []conflictExp{keyConflict([]nev{e6, e7b}, cUnresolved)}}))

	// V3x: a version 1 among alice and bob whose nonce is chosen so that
	// its version_id sorts after V1 and V2.
	var a3x canonical.Value
	var v3x string
	for i := 0; ; i++ {
		a3x = g.agr003(v1, fmt.Sprintf("overlap %d", i)).Value()
		v3x = agreement.VersionID(a3x)
		if v3x > v1 && v3x > v2 {
			break
		}
	}
	b3x := g.fullBundle(a3x)
	key3 := sortedIDs([]string{v1, v2, v3x})
	keyB := sortedIDs([]string{v2, v3x})
	if !keyLess(key, key3) || !keyLess(key3, keyB) || key3[2] != v3x {
		panic("vectorgen: overlapping keys do not have the intended order")
	}
	subjects123 := []subjectExp{subject(v1, v1), subject(v2, v2), subject(v3x, v3x)}
	dk3 := s.declare("alice", tm(21), key3, "", e6)
	vres3 := g.resolutionAgr("vres3", four, agreement.Resolution{Versions: key3, Outcome: agreement.OutcomeException}, key3).Value()
	vres3ID := agreement.VersionID(vres3)
	pr := s.propose("alice", tm(22), vresID, nil, dk3)
	pr3 := s.propose("alice", tm(23), vres3ID, nil, pr)
	ip := s.invite("alice", tm(24), "agent-a", pr, pr3)
	jp := s.join("agent-a", tm(25), &ip, ip)
	overlapEvents := plus(e6, dk3, pr, pr3, ip, jp)
	overlapAgs := ags(b2full, b1, b3x, bres, g.fullBundle(vres3))
	overlapExp := s.expect("", outcome{state: stResolved, members: four, heads: []nev{jp},
		cands: []candExp{v2Cand, vresCand(accepted, vresValid, []nev{pr}, nil),
			g.cand(candSpec{v: vres3ID, props: []nev{pr3}, participants: four, status: accepted, result: rp(expValid(vres3ID, "WITHIN_VALIDITY"))})},
		conflicts: []conflictExp{
			keyConflict([]nev{e6}, cResolved, effective),
			g.conflict(conflictSpec{versions: key3, subjects: subjects123, decls: []nev{dk3}, affected: four,
				resolutions: []resolutionExp{g.resolution(vres3ID, agreement.OutcomeException, []string{}, nil, true)}, status: cResolved}),
		}})
	add("conflict-overlapping-keys-prefix", "valid",
		"RFC-0005 §4, §10.4.1, §10.4.4: bob declares [V1, V2] (e6) and alice declares [V1, V2, V3], where V3 is a version 1 among alice and bob whose nonce the generator chose so that V3 sorts after V1 and V2; Vres (resolves [V1, V2]) and Vres3 (resolves [V1, V2, V3]) are both proposed by alice and fully consented, agent-a invited and joined. Two conflicts: [V1, V2] first (a proper prefix sorts first, element-wise; comparing the canonical JSON of the keys would put it second), each listing only the resolution with exactly its key, both RESOLVED.",
		inv("AN-005"), s.bytes(overlapEvents, overlapAgs), overlapExp)

	dA := s.declare("bob", tm(20), key3, "", e5)
	dB := s.declare("alice", tm(21), keyB, "", dA)
	pn := s.propose("alice", tm(22), vresID, nil, dB)
	in := s.invite("alice", tm(23), "agent-a", pn, pn)
	jn := s.join("agent-a", tm(24), &in, in)
	npEvents := plus(dA, dB, pn, in, jn)
	npAgs := ags(b2full, b1, b3x, bres)
	npExp := s.expect("", outcome{state: stResolved, members: four, heads: []nev{jn},
		cands: []candExp{v2Cand, vresCand(accepted, vresValid, []nev{pn}, nil)},
		conflicts: []conflictExp{
			g.conflict(conflictSpec{versions: key3, subjects: subjects123, decls: []nev{dA}, affected: four, status: cUnresolved}),
			g.conflict(conflictSpec{versions: keyB, subjects: []subjectExp{subject(v2, v2), subject(v3x, v3x)}, decls: []nev{dB}, affected: abc, status: cUnresolved}),
		}})
	add("conflict-overlapping-keys-not-prefix", "valid",
		"RFC-0005 §4, §10.4.1: with the same V3, bob declares {V1, V2, V3} and alice declares {V2, V3} (each sorted; since V3 sorts last, the shorter key is not a prefix of the longer one and sorts after it); Vres (resolves [V1, V2], a key declared by no one) is proposed and fully consented, agent-a joined. Two conflicts, the longer key first, each with resolutions [] (exact-key matching) and UNRESOLVED; affected of {V2, V3} is alice, bob and charlie.",
		inv("AN-005"), s.bytes(npEvents, npAgs), npExp)

	vexpA := g.resolutionAgr("vres expired", four, resKey, key)
	vexpA.Validity = &agreement.Validity{NotBefore: notBefore, NotAfter: "2026-12-08T11:00:00Z"}
	vexp := vexpA.Value()
	vexpID := agreement.VersionID(vexp)
	pe := s.propose("alice", tm(21), vexpID, nil, e6)
	ie := s.invite("alice", tm(22), "agent-a", pe, pe)
	je := s.join("agent-a", tm(23), &ie, ie)
	add("conflict-resolution-expired", "valid",
		"RFC-0005 §10.4.1 InForce, §10.4.3: a resolution of [V1, V2] like Vres whose validity ended at 2026-12-08T11:00:00Z, before the verification time; fully consented, agent-a joined. Inner VALID with window AFTER_VALIDITY and the candidate ACCEPTED, but effective false (not in force); UNRESOLVED.",
		inv("AN-005", "NEG-011"), s.bytes(plus(e6, pe, ie, je), ags(b2full, b1, g.fullBundle(vexp))),
		s.expect("", outcome{state: stResolved, members: four, heads: []nev{je},
			cands:     []candExp{v2Cand, g.cand(candSpec{v: vexpID, props: []nev{pe}, participants: four, status: accepted, result: rp(expValid(vexpID, "AFTER_VALIDITY"))})},
			conflicts: []conflictExp{keyConflict([]nev{e6}, cUnresolved, g.resolution(vexpID, agreement.OutcomeException, []string{}, nil, false))}}))

	// V1b: version 2 of AGR-001 (base V1, Bob's commitment narrowed).
	lin1 := vals(a1)
	v1bA := nextVersion(g.agr001(), "agr-001 v2", "2026-12-08T09:22:00Z")
	v1bA.Commitments[0].Text = "Bob answers scheduling requests within 1 business day."
	v1b := v1bA.Value()
	v1bID := agreement.VersionID(v1b)
	b1b := g.fullVersionBundle(v1b, lin1)
	b1bNoBob := versionBundle(v1b, lin1, g.vconsent(v1b, lin1, "alice", "resource-owner"), g.vconsent(v1b, lin1, "agent-a", "agent"))
	v1bValid := rp(lineageOf(expValid(v1bID, "WITHIN_VALIDITY"), v1))
	v1bNoBob := rp(lineageOf(expIndet("E_CONSENT_MISSING", v1bID, []string{g.did("bob")}), v1))
	v1bCand := func(status string, result *expected, props []nev, unadmitted []string) candExp {
		return g.cand(candSpec{v: v1bID, props: props, participants: agr1Actors, unadmitted: unadmitted, status: status, result: result,
			version: 2, aid: v1, amendsOrigin: true})
	}
	vam := g.resolutionAgr("vam", four, agreement.Resolution{Versions: key, Outcome: agreement.OutcomeAmendment, Instruments: []string{v1bID}}, key).Value()
	vamID := agreement.VersionID(vam)
	bam := g.fullBundle(vam)
	pa := s.propose("alice", tm(21), vamID, nil, e6)
	ia := s.invite("alice", tm(22), "agent-a", pa, pa)
	ja := s.join("agent-a", tm(23), &ia, ia)
	pb := s.propose("alice", tm(24), v1bID, nil, ja)
	vamCand := g.cand(candSpec{v: vamID, props: []nev{pa}, participants: four, status: accepted, result: rp(expValid(vamID, "WITHIN_VALIDITY"))})
	// amConflict is the conflict on [V1, V2] resolved by Vam, with V1's
	// later versions and Vam's missing instruments.
	amConflict := func(status string, later, missing []string, eff bool) conflictExp {
		return g.conflict(conflictSpec{versions: key, subjects: []subjectExp{subject(v1, v1, later...), subject(v2, v2)}, decls: []nev{e6}, affected: four,
			resolutions: []resolutionExp{g.resolution(vamID, agreement.OutcomeAmendment, []string{}, missing, eff)}, status: status})
	}
	add("conflict-instrument-absent", "adversarial",
		"RFC-0005 §10.4.3: Vam, a resolution of [V1, V2] with outcome amendment and instruments [V1b] (V1b a version 2 of AGR-001), fully consented, agent-a joined; V1b is not a candidate (never proposed, its bundle absent). V1b is listed in missing_instruments; effective false; UNRESOLVED; subject V1 has later_versions [].",
		inv("AN-005"), s.bytes(plus(e6, pa, ia, ja), ags(b2full, b1, bam)),
		s.expect("", outcome{state: stResolved, members: four, heads: []nev{ja}, cands: []candExp{v2Cand, vamCand},
			conflicts: []conflictExp{amConflict(cUnresolved, nil, []string{v1bID}, false)}}))
	add("conflict-instrument-not-valid", "adversarial",
		"RFC-0005 §10.4.3: as conflict-instrument-absent, plus alice's proposal of V1b, whose bundle (lineage [V1]) lacks bob's consent: candidate V1b PENDING (inner INDETERMINATE E_CONSENT_MISSING), version 2, agreement_id V1, amends_origin true. V1b is not in force, so it is listed in missing_instruments; effective false; UNRESOLVED; subject V1 has later_versions [V1b]; state PARTIALLY_RESOLVED.",
		inv("AN-005", "NEG-006"), s.bytes(plus(e6, pa, ia, ja, pb), ags(b2full, b1, bam, b1bNoBob)),
		s.expect("", outcome{state: stPartial, members: four, heads: []nev{pb}, cands: []candExp{v2Cand, vamCand, v1bCand(pending, v1bNoBob, []nev{pb}, nil)},
			conflicts: []conflictExp{amConflict(cUnresolved, []string{v1bID}, []string{v1bID}, false)}}))

	vam3 := g.resolutionAgr("vam v3", four, agreement.Resolution{Versions: key, Outcome: agreement.OutcomeAmendment, Instruments: []string{v3}}, key).Value()
	vam3ID := agreement.VersionID(vam3)
	pa3 := s.propose("alice", tm(21), vam3ID, nil, e6)
	ia3 := s.invite("alice", tm(22), "agent-a", pa3, pa3)
	ja3 := s.join("agent-a", tm(23), &ia3, ia3)
	pv3 := s.propose("alice", tm(24), v3, nil, ja3)
	add("conflict-instrument-lineage-mismatch", "adversarial",
		"RFC-0005 §10.4.3: a resolution of [V1, V2] with outcome amendment whose only instrument is V3 (AGR-003, a version 1 among alice and bob, proposed by alice and fully consented: ACCEPTED and in force). V3's lineage ([]) contains neither V1 nor V2, so V3 is listed in missing_instruments; effective false; UNRESOLVED.",
		inv("AN-005"), s.bytes(plus(e6, pa3, ia3, ja3, pv3), ags(b2full, b1, g.fullBundle(vam3), b3full)),
		s.expect("", outcome{state: stResolved, members: four, heads: []nev{pv3},
			cands: []candExp{v2Cand,
				g.cand(candSpec{v: vam3ID, props: []nev{pa3}, participants: four, status: accepted, result: rp(expValid(vam3ID, "WITHIN_VALIDITY"))}),
				g.cand(candSpec{v: v3, props: []nev{pv3}, participants: ab, status: accepted, result: v3Valid})},
			conflicts: []conflictExp{keyConflict([]nev{e6}, cUnresolved, g.resolution(vam3ID, agreement.OutcomeAmendment, []string{}, []string{v3}, false))}}))
	add("conflict-instrument-in-force", "valid",
		"RFC-0005 §19 step 11 (amendment variant), §10.4.3: Vam (outcome amendment, instruments [V1b]) fully consented, and V1b (version 2 of AGR-001, base V1, lineage [V1], Bob's commitment narrowed) proposed by alice and consented by alice, agent-a and bob: V1b ACCEPTED (version 2, agreement_id V1, amends_origin true) and in force. missing_instruments []; effective true; RESOLVED; subject V1 has later_versions [V1b].",
		inv("AN-004", "AN-005", "NEG-006"), s.bytes(plus(e6, pa, ia, ja, pb), ags(b2full, b1, bam, b1b)),
		s.expect("", outcome{state: stResolved, members: four, heads: []nev{pb}, cands: []candExp{v2Cand, vamCand, v1bCand(accepted, v1bValid, []nev{pb}, nil)},
			conflicts: []conflictExp{amConflict(cResolved, []string{v1bID}, nil, true)}}))

	vam0 := g.resolutionAgr("vam no instruments", four, agreement.Resolution{Versions: key, Outcome: agreement.OutcomeAmendment}, key).Value()
	vam0ID := agreement.VersionID(vam0)
	p0 := s.propose("alice", tm(21), vam0ID, nil, e6)
	i0 := s.invite("alice", tm(22), "agent-a", p0, p0)
	j0 := s.join("agent-a", tm(23), &i0, i0)
	add("conflict-amendment-without-instruments", "valid",
		"RFC-0005 §10.4.3: a resolution of [V1, V2] with outcome amendment and no instruments, consented by every affected actor (agent-a joined). missing_instruments []; effective true; RESOLVED: the outcome is a consented label, checked only through instruments.",
		inv("AN-004", "AN-005"), s.bytes(plus(e6, p0, i0, j0), ags(b2full, b1, g.fullBundle(vam0))),
		s.expect("", outcome{state: stResolved, members: four, heads: []nev{j0},
			cands:     []candExp{v2Cand, g.cand(candSpec{v: vam0ID, props: []nev{p0}, participants: four, status: accepted, result: rp(expValid(vam0ID, "WITHIN_VALIDITY"))})},
			conflicts: []conflictExp{keyConflict([]nev{e6}, cResolved, g.resolution(vam0ID, agreement.OutcomeAmendment, []string{}, nil, true))}}))

	v1cA := nextVersion(g.agr001(), "agr-001 v2 dave", "2026-12-08T09:22:00Z")
	v1cA.Participants = append(v1cA.Participants, agreement.Participant{Actor: g.did("dave"), Role: "participant"})
	v1c := v1cA.Value()
	v1cID := agreement.VersionID(v1c)
	b1c := versionBundle(v1c, lin1, g.vconsent(v1c, lin1, "alice", "resource-owner"), g.vconsent(v1c, lin1, "agent-a", "agent"), g.vconsent(v1c, lin1, "bob", "counterparty"))
	pc := s.propose("alice", tm(24), v1cID, nil, e9)
	add("conflict-stale-key-later-version", "adversarial",
		"RFC-0005 §10.4.2, §10.4.4: the approval of step 11, plus V1c (a version 2 of AGR-001 adding dave, who neither joins nor consents; lineage [V1]) proposed by alice: V1c PENDING (inner INDETERMINATE E_CONSENT_MISSING, missing [dave]), version 2, agreement_id V1, amends_origin true, unadmitted [dave]. The conflict on [V1, V2] is resolved by the four original actors: RESOLVED (dave is not in affected), and subject V1 shows later_versions [V1c] (RESOLVED covers the exact versions only); state PARTIALLY_RESOLVED.",
		inv("AN-004", "NEG-006"), s.bytes(plus(e6, e7, e8, e9, pc), ags(b2full, b1, bres, b1c)),
		s.expect("", outcome{state: stPartial, members: four, heads: []nev{pc},
			cands: []candExp{v2Cand, vresCand(accepted, vresValid, []nev{e7}, nil),
				g.cand(candSpec{v: v1cID, props: []nev{pc}, participants: []string{"alice", "agent-a", "bob", "dave"}, unadmitted: []string{"dave"}, status: pending,
					result: rp(lineageOf(expIndet("E_CONSENT_MISSING", v1cID, []string{g.did("dave")}), v1)), version: 2, aid: v1, amendsOrigin: true})},
			conflicts: []conflictExp{g.conflict(conflictSpec{versions: key, subjects: []subjectExp{subject(v1, v1, v1cID), subject(v2, v2)}, decls: []nev{e6},
				affected: four, resolutions: []resolutionExp{effective}, status: cResolved})}}))

	keyL := sortedIDs([]string{v1bID, v2})
	dL := s.declare("bob", tm(20), keyL, "", e5)
	vresL := g.resolutionAgr("vres lineage missing", four, agreement.Resolution{Versions: keyL, Outcome: agreement.OutcomeException}, keyL).Value()
	vresLID := agreement.VersionID(vresL)
	pl := s.propose("alice", tm(21), vresLID, nil, dL)
	il := s.invite("alice", tm(22), "agent-a", pl, pl)
	jl := s.join("agent-a", tm(23), &il, il)
	b1bNoLin := agreement.Bundle(v1b, g.allVConsents(v1b, lin1)...)
	add("conflict-subject-lineage-missing", "adversarial",
		"RFC-0005 §9.8.1, O5, §10.4.2: bob declares [V1b, V2], where V1b's bundle (version 2 of AGR-001, all consents) is embedded without its lineage: Structure(V1b) has participants (A1–A5 pass) but agreement_id null (A7.1 halts). Subject V1b has agreement_id null, yet affected is computed from participants (alice, agent-a, bob, charlie): affected is null only when a subject's content is absent or fails A1–A5. Vres' (resolves [V1b, V2] sorted) fully consented by the four, agent-a joined, is effective; RESOLVED.",
		inv("AN-004", "AN-005"), s.bytes(plus(dL, pl, il, jl), ags(b2full, b1bNoLin, g.fullBundle(vresL))),
		s.expect("", outcome{state: stResolved, members: four, heads: []nev{jl},
			cands: []candExp{v2Cand, g.cand(candSpec{v: vresLID, props: []nev{pl}, participants: four, status: accepted, result: rp(expValid(vresLID, "WITHIN_VALIDITY"))})},
			conflicts: []conflictExp{g.conflict(conflictSpec{versions: keyL, subjects: []subjectExp{subject(v1bID, ""), subject(v2, v2)}, decls: []nev{dL}, affected: four,
				resolutions: []resolutionExp{g.resolution(vresLID, agreement.OutcomeException, []string{}, nil, true)}, status: cResolved})}}))

	// ------------------------------------------------------------------
	// Amendment candidates (RFC-0005 §10.1, §12.4).
	// ------------------------------------------------------------------
	pv := s.propose("alice", tm(20), v1bID, nil, e5)
	iv := s.invite("alice", tm(21), "agent-a", pv, pv)
	jv := s.join("agent-a", tm(22), &iv, iv)
	amendEvents := plus(pv, iv, jv)
	amendExp := s.expect("", outcome{state: stResolved, members: four, heads: []nev{jv}, cands: []candExp{v2Cand, v1bCand(accepted, v1bValid, []nev{pv}, nil)}})
	add("amendment-candidate-origin", "valid",
		"RFC-0005 §10.1, §12.4 item 3, §19 step 11 (amendment variant): alice proposes V1b, version 2 of AGR-001 (base V1, lineage [V1], Bob's commitment narrowed), in the MVP negotiation whose origin is [V1]; agent-a is invited on it and joins; alice, agent-a and bob consent. The propose is admitted (V1b is not in origin); candidate version 2, agreement_id V1, amends_origin true; ACCEPTED; RESOLVED.",
		inv("AN-004", "AN-006", "NEG-006"), s.bytes(amendEvents, ags(b2full, b1b)), amendExp)
	add("amendment-candidate-without-join", "valid",
		"RFC-0005 §10.2 rule 2, §12.4 item 3: as amendment-candidate-origin, but agent-a is never invited and never joins. V1b (VALID inner) is UNATTRIBUTED with unadmitted [agent-a]: an amendment of AGR-001 becomes ACCEPTED only with the join of every participant; PARTIALLY_RESOLVED.",
		inv("AN-003", "NEG-006"), s.bytes(plus(pv), ags(b2full, b1b)),
		s.expect("", outcome{state: stPartial, members: abc, heads: []nev{pv}, cands: []candExp{v2Cand, v1bCand(unattributed, v1bValid, []nev{pv}, []string{"agent-a"})}}))
	add("amendment-candidate-missing-consent", "valid",
		"RFC-0005 §10.2, §12.4 item 3: as amendment-candidate-origin, but V1b's bundle lacks bob's consent. V1b PENDING (inner INDETERMINATE E_CONSENT_MISSING, missing [bob]), version 2, agreement_id V1, amends_origin true: every participant of AGR-001 must consent to its amendment; PARTIALLY_RESOLVED.",
		inv("AN-004", "NEG-006"), s.bytes(amendEvents, ags(b2full, b1bNoBob)),
		s.expect("", outcome{state: stPartial, members: four, heads: []nev{jv}, cands: []candExp{v2Cand, v1bCand(pending, v1bNoBob, []nev{pv}, nil)}}))

	pv1 := s.propose("alice", tm(20), v1, nil, e5)
	pvb := s.propose("alice", tm(21), v1bID, nil, pv1)
	ivb := s.invite("alice", tm(22), "agent-a", pvb, pvb)
	jvb := s.join("agent-a", tm(23), &ivb, ivb)
	add("amendment-propose-origin-v1-inert", "adversarial",
		"RFC-0005 §9.7 check 5, §12.4 items 2–3: alice proposes V1 (AGR-001, listed in genesis.origin), then V1b (its version 2, not listed); agent-a is invited on V1b and joins. propose(V1) is still inert E_ORIGIN_PROPOSED and V1 is listed in ignored_agreements; V1b is admitted and ACCEPTED (version 2, agreement_id V1, amends_origin true); RESOLVED.",
		inv("NEG-006"), s.bytes(plus(pv1, pvb, ivb, jvb), ags(b2full, b1, b1b)),
		s.expect("", outcome{state: stResolved, members: four, heads: []nev{jvb}, inert: []inertSpec{{pv1, "E_ORIGIN_PROPOSED"}}, ignored: []string{v1},
			cands: []candExp{v2Cand, v1bCand(accepted, v1bValid, []nev{pvb}, nil)}}))

	gb := g.mvpGenesis(v1)
	gb.Origin = []string{v1, v1bID}
	sb := g.scenario(gb.Value())
	evb := sb.mvpEvents(v2)
	pbx := sb.propose("alice", tm(20), v1bID, nil, evb[4])
	add("amendment-origin-lists-v1b", "adversarial",
		"RFC-0005 §12.4 item 4: a genesis whose origin lists V1 and V1b's version_id; the MVP under that genesis, then alice proposes V1b with its bundle (lineage [V1], all consents) embedded. The propose is inert E_ORIGIN_PROPOSED (a hash comparison); V1b is listed in ignored_agreements; V2 ACCEPTED, RESOLVED.",
		inv("NEG-006"), sb.bytes(append(append([]nev{}, evb...), pbx), ags(b2full, b1b)),
		sb.expect("", outcome{state: stResolved, members: abc, heads: []nev{pbx}, inert: []inertSpec{{pbx, "E_ORIGIN_PROPOSED"}}, ignored: []string{v1bID},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{evb[2]}, participants: abc, status: accepted, result: v2Valid})}}))

	gOnly := g.mvpGenesis(v1)
	gOnly.Origin = []string{v1bID}
	so := g.scenario(gOnly.Value())
	evo := so.mvpEvents(v2)
	po := so.propose("alice", tm(20), v1, nil, evo[4])
	add("amendment-origin-lists-only-v1b", "adversarial",
		"RFC-0005 §12.4 item 4 (the limit): a genesis whose origin lists only V1b's version_id, not V1; the MVP under that genesis, then alice proposes V1 (AGR-001, fully consented). The propose is admitted: candidate V1 with version 1, agreement_id V1 and amends_origin false (amends_origin flags later versions of a listed version, never earlier ones), UNATTRIBUTED (agent-a never joined); PARTIALLY_RESOLVED.",
		inv("NEG-006"), so.bytes(append(append([]nev{}, evo...), po), ags(b2full, b1)),
		so.expect("", outcome{state: stPartial, members: abc, heads: []nev{po},
			cands: []candExp{
				g.cand(candSpec{v: v2, props: []nev{evo[2]}, participants: abc, status: accepted, result: v2Valid}),
				g.cand(candSpec{v: v1, props: []nev{po}, participants: agr1Actors, unadmitted: []string{"agent-a"}, status: unattributed, result: rp(expValid(v1, "WITHIN_VALIDITY"))}),
			}}))

	v1bdA := nextVersion(g.agr001(), "agr-001 v2 self dependency", "2026-12-08T09:22:00Z")
	v1bdA.DependsOn = []agreement.Dependency{{Agreement: v1}}
	v1bd := v1bdA.Value()
	v1bdID := agreement.VersionID(v1bd)
	pd := s.propose("alice", tm(20), v1bdID, nil, e5)
	add("amendment-self-dependency", "adversarial",
		"RFC-0004 A7.5, RFC-0005 §9.8.1, §10.1: alice proposes a version 2 of AGR-001 (lineage [V1], all consents) whose depends_on names its own agreement_id V1. Inner INVALID E_DEPENDENCY; candidate participants set (A1–A5 pass), version 2, agreement_id null (A7.5 fails), amends_origin false; PENDING with unadmitted [agent-a]; PARTIALLY_RESOLVED.",
		inv("AN-002", "NEG-006"), s.bytes(plus(pd), ags(b2full, g.fullVersionBundle(v1bd, lin1))),
		s.expect("", outcome{state: stPartial, members: abc, heads: []nev{pd},
			cands: []candExp{v2Cand, g.cand(candSpec{v: v1bdID, props: []nev{pd}, participants: agr1Actors, unadmitted: []string{"agent-a"}, status: pending,
				result: rp(expInvalid("E_DEPENDENCY")), version: 2, noAID: true})}}))
	add("amendment-lineage-missing", "adversarial",
		"RFC-0004 A7.1, RFC-0005 §9.8.1, §10.1: alice proposes V1b, whose bundle carries all three consents but no lineage. Inner INDETERMINATE E_LINEAGE_MISSING (inner version_id set, agreement_id null); candidate participants set, version 2, agreement_id null, amends_origin false; PENDING with unadmitted [agent-a]; PARTIALLY_RESOLVED.",
		inv("NEG-006"), s.bytes(plus(pv), ags(b2full, b1bNoLin)),
		s.expect("", outcome{state: stPartial, members: abc, heads: []nev{pv},
			cands: []candExp{v2Cand, g.cand(candSpec{v: v1bID, props: []nev{pv}, participants: agr1Actors, unadmitted: []string{"agent-a"}, status: pending,
				result: rp(expLineageMissing(v1bID)), version: 2, noAID: true})}}))
	junk := versionBundle(v1b, lin1, append(g.allVConsents(v1b, lin1), g.vconsent(v1b, lin1, "mallory", "vendor"))...)
	add("amendment-poisoned-junk-consent", "adversarial",
		"RFC-0005 §10.1, §17 bundle poisoning: amendment-candidate-origin with mallory's correctly signed consent to V1b (mallory is not a participant) added to V1b's bundle. Inner INVALID E_NOT_PARTICIPANT; the candidate's version 2, agreement_id V1 and amends_origin true are unchanged (read from the bytes); PENDING; PARTIALLY_RESOLVED.",
		inv("NEG-006", "NEG-008"), s.bytes(amendEvents, ags(b2full, junk)),
		s.expect("", outcome{state: stPartial, members: four, heads: []nev{jv}, cands: []candExp{v2Cand, v1bCand(pending, rp(expInvalid("E_NOT_PARTICIPANT")), []nev{pv}, nil)}}))

	// The deepest legal bundle with a lineage, embedded (RFC-0005 §7.3).
	v3b := nextVersion(g.agr003(v1, "partial"), "agr-003 v2 deepest", "2026-12-08T09:24:00Z").Value()
	v3bID := agreement.VersionID(v3b)
	lin3 := vals(a3)
	dl3 := g.scopedLink("alice", "agent-a", "resource-owner", "agr-003 v2 deepest", []string{v3bID})
	b3bDeep := agreement.WithLineage(agreement.BundleWith(v3b,
		vals(g.dvconsent(v3b, lin3, "alice", "resource-owner", "agent-a", dl3.link.id), g.vconsent(v3b, lin3, "bob", "counterparty")),
		vals(dl3.link.env), vals(dl3.status)), lin3)
	pdp := s.propose("alice", tm(20), v3bID, nil, e5)
	add("limit-deepest-embedded-lineage", "valid",
		"RFC-0005 §7.3, §9.8: the deepest legal warded/0.7 RFC-0004 bundle with a lineage and without key events (depth 5 through lineage, agreement, participants, participant, and through delegations, envelope, payload, validity) embedded at depth 7: V3b, version 2 of AGR-003 (lineage [V3]), with alice's consent delegated to agent-a by a root scoped agreements [V3b] with a fresh status, proposed by alice. Its candidate result equals its standalone result: VALID, agreement_id V3, lineage [V3], one authority entry; candidate version 2, amends_origin false, ACCEPTED; RESOLVED.",
		inv("NEG-004"), s.bytes(plus(pdp), ags(b2full, b3bDeep)),
		s.expect("", outcome{state: stResolved, members: abc, heads: []nev{pdp},
			cands: []candExp{v2Cand, g.cand(candSpec{v: v3bID, props: []nev{pdp}, participants: ab, status: accepted,
				result: rp(lineageOf(withAuth(expValid(v3bID, "WITHIN_VALIDITY"), "fresh", dl3.entry), v3)), version: 2, aid: v3})}}))

	// ------------------------------------------------------------------
	// Permutation twins (§13): events, agreements and independent elements
	// shuffled (never a lineage), identical expected results.
	// ------------------------------------------------------------------
	categoryOf := func(name string) string {
		for _, v := range vs {
			if v.name == name {
				return v.category
			}
		}
		panic("no vector " + name)
	}
	twin := func(of string, events []nev, agreements []canonical.Value, exp negExpected) {
		add("twin-"+of, categoryOf(of), "RFC-0005 §13: permutation twin of "+of+" (events, agreements and independent elements shuffled; a lineage is never reordered); identical expected result.",
			inv(), s.bytes(events, agreements), exp)
	}
	twin("conflict-step10-declared", reversed(plus(e6)), ags(b1, b2full), step10)
	twin("conflict-step11-approval", permute(step11, 8, 3, 6, 0, 5, 2, 7, 1, 4),
		ags(agreement.Bundle(vres, reversed(g.allConsents(vres))...), b1, b2full), approval)
	twin("conflict-subject-missing", reversed(step11), ags(bres, b2full), missingExp)
	twin("conflict-redeclared-by-second-member", permute(plus(e6, e7a), 6, 0, 5, 1, 4, 2, 3), ags(b1, b2full), redecl2)
	twin("conflict-overlapping-keys-prefix", reversed(overlapEvents), reversed(overlapAgs), overlapExp)
	twin("conflict-overlapping-keys-not-prefix", reversed(npEvents), reversed(npAgs), npExp)
	twin("conflict-key-16-versions", reversed(plus(d16)), reversed(agrs16), key16Exp)
	twin("amendment-candidate-origin", reversed(amendEvents), ags(b1b, b2full), amendExp)

	// ------------------------------------------------------------------
	// Lineage poisoning and later_versions (RFC-0005 §10.1, §10.4.2, §17).
	// Appended after the twins so that earlier numbers are unchanged.
	// ------------------------------------------------------------------
	b1bExtra := versionBundle(v1b, vals(a1, a1), g.allVConsents(v1b, lin1)...)
	add("amendment-poisoned-lineage", "adversarial",
		"RFC-0005 §10.1, §17 lineage poisoning, RFC-0004 A7.1: amendment-candidate-origin with V1b's lineage [V1, V1] (one element too many) instead of [V1], every consent unchanged; vid(V1b) does not cover the lineage, so the propose still names it. Inner INVALID E_LINEAGE; the candidate keeps version 2 and its participants (read from the agreement bytes), but agreement_id is null and amends_origin false; PENDING, never ACCEPTED; PARTIALLY_RESOLVED.",
		inv("NEG-006", "NEG-008"), s.bytes(amendEvents, ags(b2full, b1bExtra)),
		s.expect("", outcome{state: stPartial, members: four, heads: []nev{jv},
			cands: []candExp{v2Cand, g.cand(candSpec{v: v1bID, props: []nev{pv}, participants: agr1Actors, status: pending,
				result: rp(expInvalid("E_LINEAGE")), version: 2, noAID: true})}}))
	b2Lin := agreement.WithLineage(b2full, lin1)
	add("candidate-version-1-with-lineage", "adversarial",
		"RFC-0005 §10.1, §17 lineage poisoning, RFC-0004 A7.1: the MVP (steps 1–7) with V2's bundle (a version 1, every consent) carrying the member lineage [AGR-001], which vid(V2) does not cover. Inner INVALID E_LINEAGE; candidate V2 keeps version 1 and its participants, but agreement_id is null (a version 1 has agreement_id V only when its lineage is empty) and amends_origin false; PENDING; UNDER_DISCUSSION.",
		inv("NEG-008"), s.bytes(mvp, ags(b2Lin)),
		s.expect("", outcome{state: stDiscussion, members: abc, heads: []nev{e5},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, status: pending,
				result: rp(expInvalid("E_LINEAGE")), noAID: true})}}))

	// V1d: version 3 of AGR-001 over V1b, its nonce chosen so that its
	// version_id sorts before V1b's (later_versions is sorted by
	// version_id, not by version).
	var v1dA agreement.Agreement
	var v1dID string
	for i := 0; ; i++ {
		v1dA = nextVersion(v1bA, fmt.Sprintf("agr-001 v3 later %d", i), "2026-12-08T09:23:00Z")
		v1dID = agreement.VersionID(v1dA.Value())
		if v1dID < v1bID {
			break
		}
	}
	lin1b := vals(a1, v1b)
	pl2 := s.propose("alice", tm(21), v1bID, nil, e6)
	pl3 := s.propose("alice", tm(22), v1dID, nil, pl2)
	draftMissing := []string{g.did("alice"), g.did("agent-a"), g.did("bob")}
	add("conflict-subject-two-later-versions", "valid",
		"RFC-0005 §10.4.2: step 10 (bob declares [V1, V2]), then alice proposes V1b (version 2 of AGR-001, lineage [V1]) and V1d (its version 3, lineage [V1, V1b]), both drafts with their lineage and no consents; the generator chose V1d's nonce so that vid(V1d) sorts before vid(V1b). Subject V1 has later_versions [V1d, V1b]: the candidates and subjects whose lineage contains V1, sorted by version_id, not by version; subject V2 has none. Both candidates PENDING (inner INDETERMINATE E_CONSENT_MISSING, missing alice, agent-a and bob), agreement_id V1, amends_origin true, unadmitted [agent-a]; the conflict UNRESOLVED; PARTIALLY_RESOLVED.",
		inv("AN-004", "AN-005", "NEG-006"), s.bytes(plus(e6, pl2, pl3), ags(b2full, b1, versionBundle(v1b, lin1), versionBundle(v1dA.Value(), lin1b))),
		s.expect("", outcome{state: stPartial, members: abc, heads: []nev{pl3},
			cands: []candExp{v2Cand,
				g.cand(candSpec{v: v1bID, props: []nev{pl2}, participants: agr1Actors, unadmitted: []string{"agent-a"}, status: pending,
					result: rp(lineageOf(expIndet("E_CONSENT_MISSING", v1bID, draftMissing), v1)), version: 2, aid: v1, amendsOrigin: true}),
				g.cand(candSpec{v: v1dID, props: []nev{pl3}, participants: agr1Actors, unadmitted: []string{"agent-a"}, status: pending,
					result: rp(lineageOf(expIndet("E_CONSENT_MISSING", v1dID, draftMissing), v1, v1bID)), version: 3, aid: v1, amendsOrigin: true})},
			conflicts: []conflictExp{g.conflict(conflictSpec{versions: key, subjects: []subjectExp{subject(v1, v1, v1bID, v1dID), subject(v2, v2)},
				decls: []nev{e6}, affected: four, status: cUnresolved})}}))

	return vs
}
