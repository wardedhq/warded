// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/negotiation"
)

// Status and state names of RFC-0005 §10.2–§10.3.
const (
	accepted     = "ACCEPTED"
	unattributed = "UNATTRIBUTED"
	withdrawnSt  = "WITHDRAWN"
	rejected     = "REJECTED"
	pending      = "PENDING"

	stOpen       = "OPEN"
	stDiscussion = "UNDER_DISCUSSION"
	stPartial    = "PARTIALLY_RESOLVED"
	stResolved   = "RESOLVED"
	stNoAgree    = "NO_AGREEMENT"
)

// negotiationVectors returns the negotiation vectors (testvectors/README.md,
// "Required coverage for M3"). Every expected result is written by hand
// from RFC-0005 §9–§11 and RFC-0004 §8–§9: verdicts, codes, states,
// statuses, members, participants, inert codes and inner results are
// stated here; only identifiers are computed (negotiation_id, event_id,
// version_id, delegation_id) and lists are put in the byte order RFC-0005
// §4 defines.
func (g *gen) negotiationVectors() []negVector {
	var vs []negVector
	add := func(name, category, desc string, inv []string, bundle []byte, exp negExpected) {
		vs = append(vs, negVector{name: name, desc: desc, category: category, invariants: inv, at: verifyAt, bundle: bundle, exp: exp})
	}
	inv := func(ids ...string) []string { return ids }
	abc := []string{"alice", "bob", "charlie"}
	ab := []string{"alice", "bob"}

	// ------------------------------------------------------------------
	// The MVP scenario (RFC-0005 §19).
	// ------------------------------------------------------------------
	a1 := g.agr001().Value()
	v1 := agreement.VersionID(a1)
	b1 := g.fullBundle(a1)
	a2 := g.agr002(v1).Value()
	v2 := agreement.VersionID(a2)
	b2full := g.fullBundle(a2)
	b2draft := agreement.Bundle(a2)
	a3 := g.agr003(v1, "partial").Value()
	v3 := agreement.VersionID(a3)
	b3full := g.fullBundle(a3)
	b3draft := agreement.Bundle(a3)

	// Inner RFC-0004 results, written by hand (RFC-0004 §8.8, §9.3).
	v2Valid := rp(expValid(v2, "WITHIN_VALIDITY"))
	v2Draft := rp(expIndet("E_CONSENT_MISSING", v2, []string{g.did("alice"), g.did("bob"), g.did("charlie")}))
	v3Valid := rp(expValid(v3, "WITHIN_VALIDITY"))
	v3Draft := rp(expIndet("E_CONSENT_MISSING", v3, []string{g.did("alice"), g.did("bob")}))

	// Alice's consent to V2 delegated to agent-a, scoped agreements: [V2]
	// (RFC-0005 §19 step 6 (b)).
	dl := g.scopedLink("alice", "agent-a", "resource-owner", "agr-002", []string{v2})
	aliceD := g.dconsent(a2, "alice", "resource-owner", "agent-a", dl.link.id)
	bobC2 := g.consent(a2, "bob", "counterparty")
	charlieC2 := g.consent(a2, "charlie", "participant")
	b2deleg := agreement.BundleWith(a2, vals(aliceD, bobC2, charlieC2), vals(dl.link.env), vals(dl.status))
	v2Deleg := rp(withAuth(expValid(v2, "WITHIN_VALIDITY"), "fresh", dl.entry))

	s := g.scenario(g.mvpGenesis(v1).Value())
	e1 := s.join("alice", tm(11), nil)
	e2 := s.join("bob", tm(12), nil)
	e3 := s.propose("bob", tm(13), v2, nil, e1, e2)
	e4 := s.invite("alice", tm(14), "charlie", e3, e3)
	e5 := s.join("charlie", tm(15), &e4, e4)
	mvp := []nev{e1, e2, e3, e4, e5}
	plus := func(extra ...nev) []nev { return append(append([]nev{}, mvp...), extra...) }
	ags := func(b ...canonical.Value) []canonical.Value { return append([]canonical.Value{}, b...) }

	// v2Cand is candidate V2 proposed by e3 alone, every participant a
	// member, with the given status and inner result.
	v2Cand := func(status string, result *expected) candExp {
		return g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, status: status, result: result})
	}
	resolved := func(heads []nev, inert []inertSpec, ignored []string, cands ...candExp) outcome {
		return outcome{state: stResolved, members: abc, heads: heads, inert: inert, ignored: ignored, cands: cands}
	}
	mvpOutcome := resolved([]nev{e5}, nil, nil, v2Cand(accepted, v2Valid))

	add("mvp-resolved-self-signed", "valid",
		"RFC-0005 §19 steps 2–7: genesis (founders alice and bob, origin AGR-001, member-invite); e1 join(alice), e2 join(bob), e3 propose(bob, V2), e4 invite(alice, charlie, e3), e5 join(charlie, e4); AGR-002 (V2) with all three consents self-signed. VALID, RESOLVED, V2 ACCEPTED with unadmitted [].",
		inv("AN-003", "AN-004", "NEG-002", "NEG-004", "NEG-009", "NEG-012"), s.bytes(mvp, ags(b2full)), s.expect("", mvpOutcome))
	add("mvp-resolved-delegated", "valid",
		"RFC-0005 §19 step 6 (b): as the MVP, but alice's consent is given by agent-a through a one-link chain scoped agreements [V2], actions [agreement.consent], roles [resource-owner], with a fresh status. VALID, RESOLVED, V2 ACCEPTED, the inner authority entry present.",
		inv("NEG-003", "NEG-004", "NEG-005", "NEG-010"), s.bytes(mvp, ags(b2deleg)),
		s.expect("", resolved([]nev{e5}, nil, nil, v2Cand(accepted, v2Deleg))))

	// Snapshots (§19 steps 2–5), each closed under prev.
	openOutcome := outcome{state: stOpen, members: ab, heads: []nev{e1, e2}}
	add("snapshot-after-e2-open", "valid",
		"RFC-0005 §19 step 2, §10.3: snapshot after e2 (both founders joined, no proposal), agreements member absent (equivalent to []). VALID, OPEN, candidates [], heads [e1, e2].",
		inv(), s.bytes([]nev{e1, e2}, nil), s.expect("", openOutcome))
	add("snapshot-after-e2-agreements-empty", "valid",
		"RFC-0005 §7.1: the same snapshot with agreements: [] gives exactly the same result as with the member absent.",
		inv(), s.bytes([]nev{e1, e2}, ags()), s.expect("", openOutcome))
	add("snapshot-after-e3-draft", "valid",
		"RFC-0005 §19 step 3: snapshot after e3 with the draft (consents []). VALID, UNDER_DISCUSSION; V2 PENDING, inner INDETERMINATE E_CONSENT_MISSING, unadmitted [charlie].",
		inv("NEG-002"), s.bytes([]nev{e1, e2, e3}, ags(b2draft)),
		s.expect("", outcome{state: stDiscussion, members: ab, heads: []nev{e3},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, unadmitted: []string{"charlie"}, status: pending, result: v2Draft})}}))
	discussion := func(heads []nev, inert []inertSpec, ignored []string, cands ...candExp) outcome {
		return outcome{state: stDiscussion, members: abc, heads: heads, inert: inert, ignored: ignored, cands: cands}
	}
	add("snapshot-after-e5-no-consents", "valid",
		"RFC-0005 §19 step 5: snapshot after e5 (charlie joined) without consents. VALID, UNDER_DISCUSSION; V2 PENDING, unadmitted [] (joining is not consent, NEG-002).",
		inv("NEG-002"), s.bytes(mvp, ags(b2draft)), s.expect("", discussion([]nev{e5}, nil, nil, v2Cand(pending, v2Draft))))

	// ------------------------------------------------------------------
	// AGR-001 unchanged (§12.4, §19 step 9).
	// ------------------------------------------------------------------
	e6v1 := s.propose("alice", tm(20), v1, nil, e5)
	add("origin-proposed-relabel", "adversarial",
		"RFC-0005 §9.7 check 5, §12.4: a member (alice) proposes V1 = AGR-001, listed in genesis.origin, with AGR-001's bundle embedded. The propose is inert E_ORIGIN_PROPOSED; V1 is not a candidate, its bundle passes O3, is not run and is listed in ignored_agreements. VALID, RESOLVED.",
		inv("NEG-006", "AN-001"), s.bytes(plus(e6v1), ags(b2full, b1)),
		s.expect("", resolved([]nev{e6v1}, []inertSpec{{e6v1, "E_ORIGIN_PROPOSED"}}, []string{v1}, v2Cand(accepted, v2Valid))))
	add("agr-001-unreferenced", "adversarial",
		"RFC-0005 O3: AGR-001's bundle embedded with no propose naming V1 (E_UNREFERENCED_AGREEMENT).",
		inv("NEG-006"), s.bytes(mvp, ags(b2full, b1)), expNegInvalid("E_UNREFERENCED_AGREEMENT"))
	scope := g.scopedLink("alice", "agent-a", "resource-owner", "agr-001 scope", []string{v1})
	b2scope := agreement.BundleWith(a2, vals(g.dconsent(a2, "alice", "resource-owner", "agent-a", scope.link.id), bobC2, charlieC2),
		vals(scope.link.env), vals(scope.status))
	add("circumvention-delegation-scoped-v1", "adversarial",
		"RFC-0005 §17 circumvention, handoff §9: alice's consent to V2 is given by agent-a under a delegation scoped agreements [V1] (AGR-001). Outer VALID, V2 PENDING with inner INVALID E_SCOPE (inner agreement_id null); the candidate's version 1 and agreement_id V2 are read from the agreement bytes (RFC-0005 §10.1, §21.3); UNDER_DISCUSSION.",
		inv("NEG-001", "NEG-003", "NEG-005"), s.bytes(mvp, ags(b2scope)),
		s.expect("", discussion([]nev{e5}, nil, nil, v2Cand(pending, rp(expInvalid("E_SCOPE"))))))

	// ------------------------------------------------------------------
	// Retroactive revocation (§19 step 12).
	// ------------------------------------------------------------------
	revoking := g.status("alice", "2026-12-08T11:00:00Z", nil, []string{dl.link.id})
	b2revoked := agreement.BundleWith(a2, vals(aliceD, bobC2, charlieC2), vals(dl.link.env), vals(dl.status, revoking))
	e6v3 := s.propose("alice", tm(20), v3, nil, e5)
	v3Cand := func(status string, result *expected, props ...nev) candExp {
		return g.cand(candSpec{v: v3, props: props, participants: ab, status: status, result: result})
	}
	revEvents := plus(e6v3)
	revAgs := ags(b2revoked, b3full)
	revExp := s.expect("", outcome{state: stPartial, members: abc, heads: []nev{e6v3},
		cands: []candExp{v2Cand(pending, rp(expInvalid("E_REVOKED"))), v3Cand(accepted, v3Valid, e6v3)}})
	add("revocation-retroactive", "adversarial",
		"RFC-0005 §19 step 12, P-d: the delegated MVP plus candidate V3 (alice and bob, proposed by alice, self-signed); alice's status revoking agent-a's delegation is added to the V2 bundle. Outer VALID; V2 PENDING with inner INVALID E_REVOKED, participants still [alice, bob, charlie] and agreement_id still V2 (read from the agreement bytes); V3 ACCEPTED; PARTIALLY_RESOLVED.",
		inv("NEG-008", "NEG-010", "NEG-004"), s.bytes(revEvents, revAgs), revExp)

	// ------------------------------------------------------------------
	// Verdict codes (§15).
	// ------------------------------------------------------------------
	other := g.mvpGenesis(v1)
	other.Nonce = nonce("negotiation other")
	so := g.scenario(other.Value())
	foreign := so.join("alice", tm(20), nil, e5)
	add("wrong-negotiation", "adversarial",
		"RFC-0005 V2, §17 replay across negotiations: alice's correctly signed join names the negotiation_id of another genesis (another nonce) (E_WRONG_NEGOTIATION).",
		inv("NEG-009"), s.bytes(plus(foreign), ags(b2full)), expNegInvalid("E_WRONG_NEGOTIATION"))
	add("duplicate-event-identical", "adversarial",
		"RFC-0005 V4: e5 appears twice with identical bytes (E_DUPLICATE_EVENT).",
		inv(), s.bytes(plus(e5), ags(b2full)), expNegInvalid("E_DUPLICATE_EVENT"))
	zeroSig := e5.withEnv(agreement.Envelope(e5.payload, agreement.AlgEd25519, g.did("charlie"), strings.Repeat("A", 86)))
	add("duplicate-event-different-signature", "adversarial",
		"RFC-0005 V4, §7.2: e5, then a copy of e5 with the same payload (same event_id) and different signature bytes (all zero). V4 precedes V7 (E_DUPLICATE_EVENT).",
		inv(), s.bytes(plus(zeroSig), ags(b2full)), expNegInvalid("E_DUPLICATE_EVENT"))
	add("duplicate-agreement", "adversarial",
		"RFC-0005 O2: the V2 bundle with consents and the V2 draft (same vid, different bytes) are both embedded (E_DUPLICATE_AGREEMENT).",
		inv(), s.bytes(mvp, ags(b2full, b2draft)), expNegInvalid("E_DUPLICATE_AGREEMENT"))
	a3x := g.agr003(v1, "smuggled")
	b03 := g.respecBundle(a3x, "warded/0.3")
	add("unreferenced-agreement-warded-0-3", "adversarial",
		"RFC-0005 O3, §17 consent smuggling: a well-formed warded/0.3 bundle (agreement and consents warded/0.3) is embedded with no propose naming its vid (E_UNREFERENCED_AGREEMENT), although its own run would halt at RFC-0004 B1.",
		inv(), s.bytes(mvp, ags(b2full, b03)), expNegInvalid("E_UNREFERENCED_AGREEMENT"))
	a3v1 := g.agr003(v1, "version-2")
	a3v2 := nextVersion(a3v1, "agr-003 version-2", "2026-12-08T09:21:00Z")
	a3v2V := a3v2.Value()
	bVer2 := agreement.Bundle(a3v2V, g.allVConsents(a3v2V, vals(a3v1.Value()))...)
	add("unreferenced-agreement-version-2", "adversarial",
		"RFC-0005 O3, §17 consent smuggling: a warded/0.8 bundle of a version 2 agreement (with base and both consents, without its lineage) is embedded with no propose or declare-conflict naming its vid (E_UNREFERENCED_AGREEMENT), although its own run would halt at RFC-0004 A7.1 (E_LINEAGE_MISSING).",
		inv(), s.bytes(mvp, ags(b2full, bVer2)), expNegInvalid("E_UNREFERENCED_AGREEMENT"))

	dangling := s.invite("bob", tm(20), "mallory", e3, e5, nev{id: fillerID("dangling prev")})
	add("event-missing", "indeterminate",
		"RFC-0005 G1: bob's invite cites e5 and an event_id that no element of events has (a dangling prev). INDETERMINATE E_EVENT_MISSING with every field computed: the invite is unresolved, V2 ACCEPTED, RESOLVED, heads [e5].",
		inv("NEG-012"), s.bytes(plus(dangling), ags(b2full)), s.expect("E_EVENT_MISSING", mvpOutcome))
	missingCand := g.cand(candSpec{v: v2, props: []nev{e3}, status: pending})
	add("proposal-content-missing", "indeterminate",
		"RFC-0005 O4: snapshot after e3 without the V2 bundle. INDETERMINATE E_PROPOSAL_CONTENT_MISSING; V2 PENDING with result, agreement_id, participants and unadmitted null; UNDER_DISCUSSION.",
		inv(), s.bytes([]nev{e1, e2, e3}, nil),
		s.expect("E_PROPOSAL_CONTENT_MISSING", outcome{state: stDiscussion, members: ab, heads: []nev{e3}, cands: []candExp{missingCand}}))

	add("unsupported-spec-warded-0-3", "indeterminate",
		`RFC-0005 B1: the MVP negotiation bundle with bundle spec "warded/0.3" halts with E_UNSUPPORTED_SPEC; negotiation_id and everything else null.`,
		inv(), pretty(set(s.value(mvp, ags(b2full)), "spec", S("warded/0.3"))), expNegHalt("E_UNSUPPORTED_SPEC", ""))
	add("unsupported-spec-warded-0-9", "indeterminate",
		`RFC-0005 B1: a negotiation bundle with spec "warded/0.9" (the next version) and arbitrary content halts with E_UNSUPPORTED_SPEC; negotiation_id and everything else null.`,
		inv(), []byte("{\n  \"type\": \"warded.negotiation-bundle\",\n  \"spec\": \"warded/0.9\",\n  \"negotiation\": \"opaque\",\n  \"seal\": [1, 2, 3]\n}\n"),
		expNegHalt("E_UNSUPPORTED_SPEC", ""))
	unan := g.mvpGenesis(v1)
	unan.Policy = "unanimous-invite"
	su := g.scenario(unan.Value())
	add("unsupported-admission-policy", "indeterminate",
		`RFC-0005 N5: admission policy "unanimous-invite" (pattern-valid, unsupported) halts with E_UNSUPPORTED_ADMISSION_POLICY after N4: negotiation_id set, everything else null.`,
		inv(), su.bytes([]nev{su.join("alice", tm(11), nil), su.join("bob", tm(12), nil)}, nil), expNegHalt("E_UNSUPPORTED_ADMISSION_POLICY", su.nid))

	algX := func(e nev) nev { return e.withEnv(set(e.env, "signature.alg", S("X"))) }
	add("event-alg-x", "indeterminate",
		`RFC-0005 V6: charlie's join e5 has signature alg "X": noted E_UNSUPPORTED_ALG and unusable. Charlie is not a member, so V2 (VALID inner) is UNATTRIBUTED with unadmitted [charlie]; UNDER_DISCUSSION; heads [e4].`,
		inv(), s.bytes([]nev{e1, e2, e3, e4, algX(e5)}, ags(b2full)),
		s.expect("E_UNSUPPORTED_ALG", outcome{state: stDiscussion, members: ab, heads: []nev{e4},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, unadmitted: []string{"charlie"}, status: unattributed, result: v2Valid})}}))

	// Reused codes.
	rejectedDID := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	badFounders := g.mvpGenesis(v1)
	badFounders.Founders = []string{g.did("alice"), rejectedDID}
	sb := g.scenario(badFounders.Value())
	add("founder-key-rejected", "invalid",
		fmt.Sprintf("RFC-0005 N3: the second founder is %s (RFC-0006 §6.5 entry 1, small order) (E_KEY).", identity.RejectedEncodings[0]),
		inv(), sb.bytes([]nev{sb.join("alice", tm(11), nil)}, nil), expNegInvalid("E_KEY"))
	badInvite := g.signEvent("alice", set(e4.payload, "invitee", S(identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[1])))))
	add("invitee-key-rejected", "invalid",
		fmt.Sprintf("RFC-0005 V3: alice's signed invite names the invitee %s (RFC-0006 §6.5 entry 2) (E_KEY).", identity.RejectedEncodings[1]),
		inv(), s.bytes([]nev{e1, e2, e3, badInvite}, ags(b2draft)), expNegInvalid("E_KEY"))
	rejActor := set(e5.payload, "actor", S(rejectedDID))
	add("actor-key-rejected", "invalid",
		"RFC-0005 V3 precedes V5: an event whose actor and signature.key are a small-order key (RFC-0006 §6.5 entry 1) (E_KEY).",
		inv(), s.bytes(append([]nev{e1, e2, e3, e4}, nev{env: agreement.Envelope(rejActor, agreement.AlgEd25519, rejectedDID, sigValue(e5.env))}), ags(b2full)),
		expNegInvalid("E_KEY"))
	add("signer-mismatch", "adversarial",
		"RFC-0005 V5: a payload whose actor is bob is signed by mallory with signature.key = mallory (E_SIGNER_MISMATCH).",
		inv("NEG-003"), s.bytes([]nev{e1, g.signEvent("mallory", e2.payload)}, nil), expNegInvalid("E_SIGNER_MISMATCH"))
	rawSig, _ := identity.DecodeB64URL(sigValue(e2.env))
	sEqL := append(append([]byte{}, rawSig[:32]...), le32(edL)...)
	add("signature-encoding", "adversarial",
		"RFC-0005 V7, RFC-0006 §6.4 step 2: bob's join e2 with S = L (E_SIGNATURE_ENCODING).",
		inv(), s.bytes([]nev{e1, e2.withEnv(set(e2.env, "signature.value", S(identity.EncodeB64URL(sEqL))))}, nil), expNegInvalid("E_SIGNATURE_ENCODING"))
	add("signature-forged", "adversarial",
		"RFC-0005 V8: mallory signs bob's join payload but labels the signature with bob's key (E_SIGNATURE).",
		inv("NEG-012"), s.bytes([]nev{e1, e2.withEnv(set(g.signEvent("mallory", e2.payload).env, "signature.key", S(g.did("bob"))))}, nil),
		expNegInvalid("E_SIGNATURE"))
	consentTag := agreement.SignTagged(agreement.TagConsent, e2.payload, g.actors["bob"].sk)
	add("signature-consent-tag", "adversarial",
		`RFC-0005 V8, RFC-0006 §6.2: bob signed his join payload under the tag "warded/v1/consent" instead of "warded/v1/negotiation-event" (E_SIGNATURE).`,
		inv("NEG-009"), s.bytes([]nev{e1, e2.withEnv(consentTag)}, nil), expNegInvalid("E_SIGNATURE"))
	dupFounders := g.mvpGenesis(v1)
	dupFounders.Founders = []string{g.did("alice"), g.did("bob"), g.did("alice")}
	add("duplicate-founder", "invalid",
		"RFC-0005 N2, §15: alice is listed twice in founders (E_DUPLICATE_PARTICIPANT, which here refers to founders).",
		inv(), pretty(negotiation.Bundle(dupFounders.Value(), nil, nil)), expNegInvalid("E_DUPLICATE_PARTICIPANT"))

	// Candidates whose inner run halts.
	a2x03 := g.agr002(v1)
	b2x03 := g.respecBundle(a2x03, "warded/0.3")
	agr03, _ := b2x03.Get("agreement")
	v03 := agreement.VersionID(agr03)
	s03 := s.mvpEvents(v03)
	add("proposed-warded-0-3-bundle", "adversarial",
		"RFC-0005 §10.1, §9.8: e3 proposes the vid of a warded/0.3 bundle whose agreement is warded/0.3 (AGR-002's content under warded/0.3, all consents). Outer VALID; the candidate is PENDING with inner INDETERMINATE E_UNSUPPORTED_SPEC; participants, unadmitted, version and agreement_id null (the agreement fails RFC-0004 A1), amends_origin false.",
		inv(), s.bytes(s03, ags(b2x03)),
		s.expect("", discussion([]nev{s03[4]}, nil, nil, g.cand(candSpec{v: v03, props: []nev{s03[2]}, status: pending, result: rp(expIndet("E_UNSUPPORTED_SPEC", "", nil))}))))
	a2v2 := nextVersion(g.agr002(v1), "agr-002 version-2", "2026-12-08T09:14:00Z")
	a2v2V := a2v2.Value()
	b2v2 := agreement.Bundle(a2v2V, g.allVConsents(a2v2V, vals(a2))...)
	vv2 := agreement.VersionID(a2v2V)
	sv2 := s.mvpEvents(vv2)
	add("proposed-version-2", "adversarial",
		"RFC-0005 §10.1, RFC-0004 A7.1: e3 proposes a version 2 agreement (base V2, otherwise valid under warded/0.8, all consents) whose bundle has no lineage. Outer VALID; inner INDETERMINATE E_LINEAGE_MISSING (inner version_id set, agreement_id null); candidate participants set (A1–A5 pass), unadmitted [], version 2, agreement_id null (A7.1 halts), amends_origin false; PENDING. This replaces the warded/0.4 E_UNSUPPORTED_VERSION vector.",
		inv("NEG-006"), s.bytes(sv2, ags(b2v2)),
		s.expect("", discussion([]nev{sv2[4]}, nil, nil, g.cand(candSpec{v: vv2, props: []nev{sv2[2]}, participants: abc, status: pending,
			result: rp(expLineageMissing(vv2)), version: 2, noAID: true}))))

	// An embedded warded/0.9 element of depth 31.
	nested := canonical.Array()
	for i := 1; i < 29; i++ {
		nested = canonical.Array(nested)
	}
	deep := canonical.Object(canonical.M("spec", S("warded/0.9")), canonical.M("agreement", canonical.Object(canonical.M("x", nested))))
	deepAgr, _ := deep.Get("agreement")
	sDeep := s.mvpEvents(agreement.VersionID(deepAgr))
	add("embedded-depth-31", "adversarial",
		"RFC-0005 §7.3, P1: e3 (admitted) proposes the vid of an embedded warded/0.9 element of depth 31 (29 nested arrays in its agreement member). In the negotiation bundle it reaches depth 33 (E_DEPTH), although the same element verified alone is INDETERMINATE E_UNSUPPORTED_SPEC.",
		inv(), s.bytes(sDeep, ags(deep)), expNegInvalid("E_DEPTH"))

	add("p1-duplicate-key", "invalid",
		"RFC-0005 P1: a negotiation bundle with a duplicate member name (E_DUPLICATE_KEY), before any other check.",
		inv(), replaceOnce(s.bytes([]nev{e1, e2}, nil), `"type": "warded.negotiation-bundle",`, `"type": "warded.negotiation-bundle", "type": "x",`), expNegInvalid("E_DUPLICATE_KEY"))

	// ------------------------------------------------------------------
	// Schema (E_SCHEMA).
	// ------------------------------------------------------------------
	schema := func(name, desc string, bundle []byte) {
		add(name, "invalid", desc+" (E_SCHEMA).", inv(), bundle, expNegInvalid("E_SCHEMA"))
	}
	// schemaEv replaces e3 by a signed event with payload p.
	schemaEv := func(name, desc string, signer string, p canonical.Value) {
		schema(name, desc, s.bytes([]nev{e1, e2, g.signEvent(signer, p)}, ags(b2draft)))
	}
	prevVals := func(ids ...string) canonical.Value {
		out := make([]canonical.Value, len(ids))
		for i, id := range ids {
			out[i] = S(id)
		}
		return canonical.Array(out...)
	}
	lo, hi := e1.id, e2.id
	if hi < lo {
		lo, hi = hi, lo
	}
	schemaEv("schema-prev-unsorted", "RFC-0005 §6.1, V1: e3 signed with prev in descending byte order", "bob", set(e3.payload, "prev", prevVals(hi, lo)))
	schemaEv("schema-prev-duplicate", "RFC-0005 §6.1, V1: e3 signed with prev [e1, e1] (not strictly ascending)", "bob", set(e3.payload, "prev", prevVals(e1.id, e1.id)))
	schemaEv("schema-kind-unknown", `RFC-0005 §6.1, V1: kind "accept" (no such kind; consent is the only acceptance)`, "bob", set(e3.payload, "kind", S("accept")))
	schemaEv("schema-kind-declare-conflict", `RFC-0005 §6.2, V1: e3 relabelled with kind "declare-conflict" (a kind since warded/0.5): it carries agreement, a member of propose, and lacks the required versions`, "bob", set(e3.payload, "kind", S("declare-conflict")))
	schemaEv("schema-kind-resolve", `RFC-0005 §6.5: the reserved kind "resolve" is still unknown under warded/0.8`, "bob", set(e3.payload, "kind", S("resolve")))
	schemaEv("schema-member-of-other-kind", "RFC-0005 §4, §6.2: a propose carrying proposal (a member of invite, reject and withdraw)", "bob", set(e3.payload, "proposal", S(e1.id)))
	schemaEv("schema-propose-without-agreement", "RFC-0005 §6.2: a propose without its required agreement member", "bob", del(e3.payload, "agreement"))
	schemaEv("schema-event-authority", "RFC-0005 §6.3, decision D5: an event payload with an authority member (no delegated events in warded/0.8)", "bob", set(e3.payload, "authority", S(fillerID("authority"))))
	schemaEv("schema-event-spec-0-3", `RFC-0005 §4, V1: e3 with spec "warded/0.3" inside a warded/0.8 negotiation bundle`, "bob", set(e3.payload, "spec", S("warded/0.3")))
	schemaEv("schema-event-null-member", "RFC-0005 §4: counters is null (null is never valid)", "bob", set(e3.payload, "counters", canonical.Null()))
	schema("schema-invite-role", "RFC-0005 §6.2: an invite carrying a role member (an invite carries no role, NEG-009)",
		s.bytes([]nev{e1, e2, e3, g.signEvent("alice", set(e4.payload, "role", S("participant")))}, ags(b2draft)))
	schema("schema-reject-reason-too-long", "RFC-0005 §6.2: a reject whose reason has 1025 bytes (maximum 1024)",
		s.bytes(plus(s.reject("charlie", tm(20), e3, strings.Repeat("r", 1025), e5)), ags(b2draft)))
	schema("schema-event-not-object", "RFC-0005 V1: an events element is the number 42",
		pretty(set(s.value([]nev{e1, e2}, nil), "events", canonical.Array(e1.env, canonical.Int(42)))))
	schema("schema-event-extra-envelope-member", "RFC-0005 §6.3: an event envelope with an authority member besides payload and signature",
		s.bytes([]nev{e1, e2.withEnv(set(e2.env, "authority", S(fillerID("envelope authority"))))}, nil))
	foundersEmpty := g.mvpGenesis(v1)
	foundersEmpty.Founders = []string{}
	schema("schema-founders-empty", "RFC-0005 §5.1, N1: founders is [] (1–32 required)", pretty(negotiation.Bundle(foundersEmpty.Value(), nil, nil)))
	gv := g.mvpGenesis(v1).Value()
	schema("schema-admission-extra-member", "RFC-0005 §5.1, N1: admission has a member quorum besides policy",
		pretty(negotiation.Bundle(set(gv, "admission.quorum", canonical.Int(2)), nil, nil)))
	schema("schema-admission-policy-pattern", `RFC-0005 §5.1, N1: admission.policy "Member-Invite" does not match ^[a-z][a-z0-9-]{0,62}$ (N1, not N5)`,
		pretty(negotiation.Bundle(set(gv, "admission.policy", S("Member-Invite")), nil, nil)))
	schema("schema-genesis-nonce-15-bytes", "RFC-0005 §5.1: a genesis nonce decoding to 15 bytes",
		pretty(negotiation.Bundle(set(gv, "nonce", S(identity.EncodeB64URL(nonce("short")[:15]))), nil, nil)))
	schema("schema-genesis-origin-empty", "RFC-0005 §5.1: genesis origin is [] (1–16 when present)",
		pretty(negotiation.Bundle(set(gv, "origin", canonical.Array()), nil, nil)))
	schema("schema-genesis-wrong-spec", `RFC-0005 §5.1: genesis spec "warded/0.3" inside a warded/0.8 bundle`,
		pretty(negotiation.Bundle(set(gv, "spec", S("warded/0.3")), nil, nil)))
	schema("schema-bundle-wrong-type", `RFC-0005 B2: bundle type "warded.bundle"`,
		pretty(set(s.value([]nev{e1, e2}, nil), "type", S("warded.bundle"))))
	schema("schema-bundle-unknown-member", "RFC-0005 B2: an unknown bundle member heads",
		pretty(set(s.value([]nev{e1, e2}, nil), "heads", canonical.Array())))
	schema("schema-agreements-null", "RFC-0005 B2: agreements is null (absent is [], null is never valid)",
		pretty(set(s.value([]nev{e1, e2}, nil), "agreements", canonical.Null())))
	schema("schema-agreement-element-not-object", "RFC-0005 O1: an agreements element is the number 42",
		s.bytes(mvp, ags(b2full, canonical.Int(42))))
	schema("schema-agreement-element-without-agreement", "RFC-0005 O1: an agreements element without an agreement member",
		s.bytes(mvp, ags(b2full, del(b2draft, "agreement"))))

	// ------------------------------------------------------------------
	// Inert codes (§9.7), each with an outer VALID.
	// ------------------------------------------------------------------
	unattrib := func(heads []nev, inert []inertSpec, props []nev) outcome {
		return outcome{state: stDiscussion, members: ab, heads: heads, inert: inert,
			cands: []candExp{g.cand(candSpec{v: v2, props: props, participants: abc, unadmitted: []string{"charlie"}, status: unattributed, result: v2Valid})}}
	}
	noInvite := s.join("charlie", tm(15), nil, e4)
	add("inert-not-invited-no-invite", "adversarial",
		"RFC-0005 §9.7 join check 2: charlie (not a founder) joins without an invite. Inert E_NOT_INVITED; charlie is not a member, so V2 (VALID inner) is UNATTRIBUTED; UNDER_DISCUSSION.",
		inv("AN-003"), s.bytes([]nev{e1, e2, e3, e4, noInvite}, ags(b2full)),
		s.expect("", unattrib([]nev{noInvite}, []inertSpec{{noInvite, "E_NOT_INVITED"}}, []nev{e3})))
	founderInvite := s.join("bob", tm(20), &e4, e5)
	add("inert-not-invited-founder-with-invite", "adversarial",
		"RFC-0005 §9.7 join check 1: bob, a founder, joins again citing an invite. Inert E_NOT_INVITED (not admitted with the invite ignored); bob stays a member through e2; RESOLVED.",
		inv(), s.bytes(plus(founderInvite), ags(b2full)),
		s.expect("", resolved([]nev{founderInvite}, []inertSpec{{founderInvite, "E_NOT_INVITED"}}, nil, v2Cand(accepted, v2Valid))))
	inviteMallory := s.invite("alice", tm(14), "mallory", e3, e3)
	joinWrong := s.join("charlie", tm(15), &inviteMallory, inviteMallory)
	add("inert-not-invited-wrong-invitee", "adversarial",
		"RFC-0005 §9.7 join check 2: charlie's join cites an admitted invite addressed to mallory. Inert E_NOT_INVITED; V2 UNATTRIBUTED; UNDER_DISCUSSION.",
		inv("AN-003"), s.bytes([]nev{e1, e2, e3, inviteMallory, joinWrong}, ags(b2full)),
		s.expect("", unattrib([]nev{joinWrong}, []inertSpec{{joinWrong, "E_NOT_INVITED"}}, []nev{e3})))
	joinNoPast := s.join("charlie", tm(15), &e4, e3)
	add("inert-not-invited-not-in-causal-past", "adversarial",
		"RFC-0005 §9.7 join check 2, §7.2: charlie's join cites the admitted invite e4 in its body but has prev [e3], so e4 is not in its causal past. Inert E_NOT_INVITED (never INDETERMINATE); heads [e4, the join]; V2 UNATTRIBUTED.",
		inv(), s.bytes([]nev{e1, e2, e3, e4, joinNoPast}, ags(b2full)),
		s.expect("", unattrib([]nev{e4, joinNoPast}, []inertSpec{{joinNoPast, "E_NOT_INVITED"}}, []nev{e3})))
	malloryPropose := s.propose("mallory", tm(20), v2, nil, e5)
	add("inert-not-member-outsider-propose", "adversarial",
		"RFC-0005 §9.7 check 1: mallory, not a member, proposes V2. Inert E_NOT_MEMBER; V2's proposals stay [e3]; RESOLVED.",
		inv("NEG-001", "NEG-008"), s.bytes(plus(malloryPropose), ags(b2full)),
		s.expect("", resolved([]nev{malloryPropose}, []inertSpec{{malloryPropose, "E_NOT_MEMBER"}}, nil, v2Cand(accepted, v2Valid))))
	concurrentInvite := s.invite("bob", tm(20), "mallory", e3, e2)
	add("inert-causality-concurrent-invite", "adversarial",
		"RFC-0005 §9.7 check 2: bob (a member through e2) invites mallory for e3 with prev [e2], on a branch concurrent with e3. Inert E_CAUSALITY; heads [e5, the invite]; RESOLVED.",
		inv(), s.bytes(plus(concurrentInvite), ags(b2full)),
		s.expect("", resolved([]nev{e5, concurrentInvite}, []inertSpec{{concurrentInvite, "E_CAUSALITY"}}, nil, v2Cand(accepted, v2Valid))))
	selfInvite := s.invite("alice", tm(20), "alice", e3, e5)
	add("inert-self-invite", "adversarial",
		"RFC-0005 §9.7 check 3, decision R5: alice invites herself. Schema-valid, inert E_SELF_INVITE; RESOLVED.",
		inv(), s.bytes(plus(selfInvite), ags(b2full)),
		s.expect("", resolved([]nev{selfInvite}, []inertSpec{{selfInvite, "E_SELF_INVITE"}}, nil, v2Cand(accepted, v2Valid))))
	notProposer := s.withdraw("bob", tm(21), e6v3, e6v3)
	add("inert-not-proposer", "adversarial",
		"RFC-0005 §9.7 check 4, §17 proposal hijacking: alice proposes V3 (draft), then bob withdraws alice's proposal. Inert E_NOT_PROPOSER; V3 PENDING with withdrawn false; V2 ACCEPTED; PARTIALLY_RESOLVED.",
		inv("NEG-007"), s.bytes(plus(e6v3, notProposer), ags(b2full, b3draft)),
		s.expect("", outcome{state: stPartial, members: abc, heads: []nev{notProposer}, inert: []inertSpec{{notProposer, "E_NOT_PROPOSER"}},
			cands: []candExp{v2Cand(accepted, v2Valid), v3Cand(pending, v3Draft, e6v3)}}))

	// ------------------------------------------------------------------
	// Graph shapes.
	// ------------------------------------------------------------------
	counter := s.propose("alice", tm(14), v3, &e3, e3)
	joinDiamond := s.join("charlie", tm(15), &e4, e4, counter)
	diamondEvents := []nev{e1, e2, e3, e4, counter, joinDiamond}
	diamondExp := s.expect("", outcome{state: stPartial, members: abc, heads: []nev{joinDiamond},
		cands: []candExp{v2Cand(accepted, v2Valid), g.cand(candSpec{v: v3, props: []nev{counter}, counters: []nev{e3}, participants: ab, status: pending, result: v3Draft})}})
	add("graph-diamond", "valid",
		"RFC-0005 §8, §13: after e3, alice's invite e4 and alice's counter-proposal of V3 (counters e3) are concurrent; charlie's join cites both (a diamond). V2 ACCEPTED; V3 PENDING with counters [e3]; PARTIALLY_RESOLVED; heads [the join].",
		inv(), s.bytes(diamondEvents, ags(b2full, b3draft)), diamondExp)
	add("graph-out-of-order", "valid",
		"RFC-0005 G1, §13: charlie's join e5 is listed before the invite e4 it cites. Admitted (order independence); same result as the MVP.",
		inv(), s.bytes([]nev{e1, e2, e3, e5, e4}, ags(b2full)), s.expect("", mvpOutcome))
	add("graph-unusable-ancestor", "indeterminate",
		`RFC-0005 V6, G1: alice's invite e4 has alg "X" (unusable); charlie's join e5 is unresolved without an E_EVENT_MISSING note. One note E_UNSUPPORTED_ALG; heads [e3]; V2 UNATTRIBUTED.`,
		inv(), s.bytes([]nev{e1, e2, e3, algX(e4), e5}, ags(b2full)),
		s.expect("E_UNSUPPORTED_ALG", unattrib([]nev{e3}, nil, []nev{e3})))
	honest := s.invite("alice", tm(21), "mallory", e3, malloryPropose)
	add("graph-honest-descendant-of-inert", "adversarial",
		"RFC-0005 §9.7, decision D1: mallory's inert propose (E_NOT_MEMBER) is the only prev of alice's invite, which references e3 in its body. The invite is admitted; RESOLVED.",
		inv("NEG-008"), s.bytes(plus(malloryPropose, honest), ags(b2full)),
		s.expect("", resolved([]nev{honest}, []inertSpec{{malloryPropose, "E_NOT_MEMBER"}}, nil, v2Cand(accepted, v2Valid))))
	malloryJoin := s.join("mallory", tm(20), nil, e5)
	charliePropose := s.propose("charlie", tm(21), v2, nil, malloryJoin)
	add("graph-member-through-inert-outsider", "adversarial",
		"RFC-0005 §8, §9.7: charlie's propose of V2 has as only prev mallory's inert join (E_NOT_INVITED), which cites charlie's admitted join e5. Anc is computed through inert events, so the propose is admitted: V2 has proposals [e3, charlie's] and proposers [bob, charlie].",
		inv(), s.bytes(plus(malloryJoin, charliePropose), ags(b2full)),
		s.expect("", resolved([]nev{charliePropose}, []inertSpec{{malloryJoin, "E_NOT_INVITED"}}, nil,
			g.cand(candSpec{v: v2, props: []nev{e3, charliePropose}, participants: abc, status: accepted, result: v2Valid}))))
	rejectInert := s.reject("charlie", tm(21), malloryPropose, "", malloryPropose)
	add("graph-body-reference-to-inert", "adversarial",
		"RFC-0005 §9.7 check 2, decision D1: charlie rejects mallory's inert proposal. The reject is inert E_CAUSALITY (an inert event never satisfies \"an admitted propose\"); rejected_by stays []; RESOLVED.",
		inv(), s.bytes(plus(malloryPropose, rejectInert), ags(b2full)),
		s.expect("", resolved([]nev{rejectInert}, []inertSpec{{malloryPropose, "E_NOT_MEMBER"}, {rejectInert, "E_CAUSALITY"}}, nil, v2Cand(accepted, v2Valid))))

	// ------------------------------------------------------------------
	// Concurrency and status precedence (§10.2, §13).
	// ------------------------------------------------------------------
	coPropose := s.propose("alice", tm(13), v2, nil, e1, e2)
	coEvents := []nev{e1, e2, e3, coPropose, e4, e5}
	add("concurrent-same-version", "valid",
		"RFC-0005 §10.1, §13: bob (e3) and alice propose the same V2 concurrently. One candidate with two proposals and proposers [alice, bob]; heads [alice's propose, e5]; ACCEPTED.",
		inv(), s.bytes(coEvents, ags(b2full)),
		s.expect("", resolved([]nev{coPropose, e5}, nil, nil,
			g.cand(candSpec{v: v2, props: []nev{e3, coPropose}, participants: abc, status: accepted, result: v2Valid}))))
	withdrawE3 := s.withdraw("bob", tm(20), e3, e5)
	add("withdraw-concurrent-with-final-consent", "adversarial",
		"RFC-0005 §10.2 (ACCEPTED dominates): bob withdraws e3 while all three consents exist. withdrawn true, status ACCEPTED; RESOLVED.",
		inv("NEG-004"), s.bytes(plus(withdrawE3), ags(b2full)),
		s.expect("", resolved([]nev{withdrawE3}, nil, nil, g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, withdrawn: true, status: accepted, result: v2Valid}))))
	charlieReject := s.reject("charlie", tm(20), e3, "sha256:"+hexOf("charlie private reason"), e5)
	add("reject-and-consent-same-participant", "adversarial",
		"RFC-0005 §10.2, §13 equivocation: charlie rejects e3 (reason a digest, AN-008) and also consents to V2. rejected_by [charlie], status ACCEPTED; RESOLVED.",
		inv("NEG-011"), s.bytes(plus(charlieReject), ags(b2full)),
		s.expect("", resolved([]nev{charlieReject}, nil, nil, g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, rejectedBy: []string{"charlie"}, status: accepted, result: v2Valid}))))
	inviteM := s.invite("alice", tm(20), "mallory", e3, e5)
	joinM := s.join("mallory", tm(21), &inviteM, inviteM)
	rejectM := s.reject("mallory", tm(22), e3, "", joinM)
	add("reject-by-non-participant", "adversarial",
		"RFC-0005 §10.2 rule 4, NEG-007: mallory is invited and joins, then rejects e3; mallory is not a participant of V2. rejected_by [mallory], V2 PENDING (draft); members [alice, bob, charlie, mallory]; UNDER_DISCUSSION.",
		inv("NEG-007", "NEG-011"), s.bytes(plus(inviteM, joinM, rejectM), ags(b2draft)),
		s.expect("", outcome{state: stDiscussion, members: []string{"alice", "bob", "charlie", "mallory"}, heads: []nev{rejectM},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, rejectedBy: []string{"mallory"}, status: pending, result: v2Draft})}}))
	v2Rejected := g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, rejectedBy: []string{"charlie"}, status: rejected, result: v2Draft})
	add("reject-by-participant", "valid",
		"RFC-0005 §10.2 rule 4, NEG-011: charlie, a participant, rejects e3 (draft). V2 REJECTED; the only candidate, so NO_AGREEMENT in a VALID record.",
		inv("NEG-011"), s.bytes(plus(charlieReject), ags(b2draft)),
		s.expect("", outcome{state: stNoAgree, members: abc, heads: []nev{charlieReject}, cands: []candExp{v2Rejected}}))
	withdrawCo := s.withdraw("alice", tm(21), coPropose, coPropose, withdrawE3)
	add("withdraw-one-of-two-proposals", "adversarial",
		"RFC-0005 §10.1, §17 proposal hijacking: V2 proposed by bob (e3) and alice; only bob withdraws e3. withdrawn false, PENDING (draft); UNDER_DISCUSSION.",
		inv(), s.bytes(append(append([]nev{}, coEvents...), withdrawE3), ags(b2draft)),
		s.expect("", discussion([]nev{coPropose, withdrawE3}, nil, nil,
			g.cand(candSpec{v: v2, props: []nev{e3, coPropose}, participants: abc, status: pending, result: v2Draft}))))
	add("withdraw-both-proposals", "valid",
		"RFC-0005 §10.1: V2 proposed by bob (e3) and alice; each withdraws its own proposal. withdrawn true, WITHDRAWN; NO_AGREEMENT.",
		inv(), s.bytes(append(append([]nev{}, coEvents...), withdrawE3, withdrawCo), ags(b2draft)),
		s.expect("", outcome{state: stNoAgree, members: abc, heads: []nev{withdrawCo},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{e3, coPropose}, participants: abc, withdrawn: true, status: withdrawnSt, result: v2Draft})}}))
	add("unattributed-participant-never-joined", "adversarial",
		"RFC-0005 §10.2 rule 2, decision D4: charlie is invited (e4) but never joins; the V2 bundle is VALID. UNATTRIBUTED with unadmitted [charlie] (the agreement exists but is not an outcome of this negotiation); UNDER_DISCUSSION.",
		inv("AN-001", "AN-003"), s.bytes([]nev{e1, e2, e3, e4}, ags(b2full)),
		s.expect("", unattrib([]nev{e4}, nil, []nev{e3})))
	aliceC2 := g.consent(a2, "alice", "resource-owner")
	poisonCopy := set(aliceC2, "signature.value", S(strings.Repeat("A", 86)))
	b2poisoned := agreement.Bundle(a2, aliceC2, poisonCopy)
	add("rejected-poisoned-bundle", "adversarial",
		"RFC-0005 §10.1, decision R1: charlie rejects e3; the V2 bundle holds alice's consent and a copy of it with different signature bytes (inner INVALID E_DUPLICATE_CONSENT, RFC-0004 §13). participants is read from the agreement bytes, so V2 stays REJECTED; NO_AGREEMENT.",
		inv("NEG-011", "NEG-008"), s.bytes(plus(charlieReject), ags(b2poisoned)),
		s.expect("", outcome{state: stNoAgree, members: abc, heads: []nev{charlieReject},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, rejectedBy: []string{"charlie"}, status: rejected, result: rp(expInvalid("E_DUPLICATE_CONSENT"))})}}))
	add("rejected-bundle-spec-poisoned", "adversarial",
		`RFC-0005 §10.1, §17 bundle poisoning: charlie rejects e3; the V2 element (same agreement, all consents) carries bundle spec "warded/0.9", so its inner run halts at RFC-0004 B1 (INDETERMINATE E_UNSUPPORTED_SPEC, inner agreement_id null). The agreement passes A1–A5 and A7 on its own, so participants, version 1 and agreement_id V2 are set (read from the bytes) and V2 stays REJECTED; NO_AGREEMENT.`,
		inv("NEG-011"), s.bytes(plus(charlieReject), ags(set(b2full, "spec", S("warded/0.9")))),
		s.expect("", outcome{state: stNoAgree, members: abc, heads: []nev{charlieReject},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, rejectedBy: []string{"charlie"}, status: rejected, result: rp(expIndet("E_UNSUPPORTED_SPEC", "", nil))})}}))
	am := agreement.Agreement{Version: 1, Nonce: nonce("agr-mallory"), CreatedAt: createdAt, Title: "Mallory's side deal",
		Participants: []agreement.Participant{{Actor: g.did("mallory"), Role: "vendor"}, {Actor: g.did("bob"), Role: "counterparty"}},
		Commitments:  []agreement.Commitment{}, ConsentRule: agreement.RuleUnanimous}
	amV := am.Value()
	vm := agreement.VersionID(amV)
	mallorySmuggle := s.propose("mallory", tm(20), vm, nil, e5)
	add("ignored-agreement-outsider", "adversarial",
		"RFC-0005 O3–O4, §17 consent smuggling: mallory's inert propose (E_NOT_MEMBER) names an embedded bundle that no admitted propose names. VALID; the bundle is not run; its vid is listed in ignored_agreements and is not a candidate.",
		inv("NEG-001"), s.bytes(plus(mallorySmuggle), ags(b2full, g.fullBundle(amV))),
		s.expect("", resolved([]nev{mallorySmuggle}, []inertSpec{{mallorySmuggle, "E_NOT_MEMBER"}}, []string{vm}, v2Cand(accepted, v2Valid))))

	// ------------------------------------------------------------------
	// Negotiation states (§10.3). OPEN and UNDER_DISCUSSION: snapshots.
	// ------------------------------------------------------------------
	partialExp := s.expect("", outcome{state: stPartial, members: abc, heads: []nev{e6v3},
		cands: []candExp{v2Cand(accepted, v2Valid), v3Cand(pending, v3Draft, e6v3)}})
	add("state-partially-resolved", "valid",
		"RFC-0005 §10.3, §12.2: V2 ACCEPTED and V3 (alice and bob, a subset) proposed by alice and PENDING. PARTIALLY_RESOLVED.",
		inv(), s.bytes(plus(e6v3), ags(b2full, b3draft)), partialExp)
	bobRejectsV3 := s.reject("bob", tm(21), e6v3, "sha256:"+hexOf("bob private reason"), e6v3)
	resolvedRejExp := s.expect("", outcome{state: stResolved, members: abc, heads: []nev{bobRejectsV3},
		cands: []candExp{v2Cand(accepted, v2Valid), g.cand(candSpec{v: v3, props: []nev{e6v3}, participants: ab, rejectedBy: []string{"bob"}, status: rejected, result: v3Draft})}})
	add("state-resolved-with-rejection", "valid",
		"RFC-0005 §10.3: V2 ACCEPTED; alice proposes V3 and bob, a participant of V3, rejects it. V3 REJECTED, state RESOLVED (handoff §7.4: a new agreement and a recorded disagreement).",
		inv("NEG-011"), s.bytes(plus(e6v3, bobRejectsV3), ags(b2full, b3draft)), resolvedRejExp)
	withdrawV3 := s.withdraw("alice", tm(21), e6v3, e6v3)
	noAgreeEvents := plus(charlieReject, e6v3, withdrawV3)
	noAgreeAgs := ags(b2draft, b3draft)
	noAgreeExp := s.expect("", outcome{state: stNoAgree, members: abc, heads: []nev{charlieReject, withdrawV3},
		cands: []candExp{v2Rejected, g.cand(candSpec{v: v3, props: []nev{e6v3}, participants: ab, withdrawn: true, status: withdrawnSt, result: v3Draft})}})
	add("state-no-agreement", "valid",
		"RFC-0005 §10.3: charlie rejects V2 (REJECTED); alice proposes then withdraws V3 (WITHDRAWN). Every candidate REJECTED or WITHDRAWN: NO_AGREEMENT.",
		inv("NEG-011"), s.bytes(noAgreeEvents, noAgreeAgs), noAgreeExp)

	// ------------------------------------------------------------------
	// Permutation twins (§13): events and agreements shuffled, identical
	// expected results.
	// ------------------------------------------------------------------
	categoryOf := func(name string) string {
		for _, v := range vs {
			if v.name == name {
				return v.category
			}
		}
		panic("no vector " + name)
	}
	twin := func(name, of string, events []nev, agreements []canonical.Value, exp negExpected) {
		add(name, categoryOf(of), "RFC-0005 §13: permutation twin of "+of+" (events and agreements shuffled); identical expected result.", inv(), s.bytes(events, agreements), exp)
	}
	twin("twin-mvp-resolved-self-signed", "mvp-resolved-self-signed", permute(mvp, 4, 2, 0, 3, 1), ags(b2full), s.expect("", mvpOutcome))
	twin("twin-revocation-retroactive", "revocation-retroactive", reversed(revEvents), reversed(revAgs), revExp)
	twin("twin-graph-diamond", "graph-diamond", permute(diamondEvents, 5, 3, 1, 4, 0, 2), ags(b3draft, b2full), diamondExp)
	twin("twin-state-partially-resolved", "state-partially-resolved", reversed(plus(e6v3)), ags(b3draft, b2full), partialExp)
	twin("twin-state-resolved-with-rejection", "state-resolved-with-rejection", permute(plus(e6v3, bobRejectsV3), 6, 0, 5, 1, 4, 2, 3), ags(b3draft, b2full), resolvedRejExp)
	twin("twin-state-no-agreement", "state-no-agreement", reversed(noAgreeEvents), reversed(noAgreeAgs), noAgreeExp)
	twin("twin-origin-proposed-relabel", "origin-proposed-relabel", reversed(plus(e6v1)), ags(b1, b2full),
		s.expect("", resolved([]nev{e6v1}, []inertSpec{{e6v1, "E_ORIGIN_PROPOSED"}}, []string{v1}, v2Cand(accepted, v2Valid))))

	// Order of notes: V6, then G1, then O4, whatever the array order.
	noteAlg := algX(s.reject("charlie", tm(22), e3, "", e5))
	noteEvents := plus(e6v3, dangling, noteAlg)
	notesOutcome := outcome{state: stPartial, members: abc, heads: []nev{e6v3},
		cands: []candExp{v2Cand(accepted, v2Valid), g.cand(candSpec{v: v3, props: []nev{e6v3}, status: pending})}}
	add("notes-order-v6-g1-o4", "indeterminate",
		`RFC-0005 §11.3 order of notes: a G1 note (bob's invite with a dangling prev), an O4 note (alice's proposal of V3 without content) and a V6 note (charlie's reject with alg "X", listed last). error is the V6 note, E_UNSUPPORTED_ALG; PARTIALLY_RESOLVED.`,
		inv(), s.bytes(noteEvents, ags(b2full)), s.expect("E_UNSUPPORTED_ALG", notesOutcome))
	add("twin-notes-order-v6-g1-o4", "indeterminate",
		"RFC-0005 §11.3, §13: permutation twin of notes-order-v6-g1-o4 (events reversed); identical result, E_UNSUPPORTED_ALG.",
		inv(), s.bytes(reversed(noteEvents), ags(b2full)), s.expect("E_UNSUPPORTED_ALG", notesOutcome))
	add("notes-order-g1-o4", "indeterminate",
		"RFC-0005 §11.3 order of notes: an O4 note (alice's proposal of V3 without content) and a G1 note (bob's invite with a dangling prev, listed last). error is the G1 note, E_EVENT_MISSING.",
		inv(), s.bytes(plus(e6v3, dangling), ags(b2full)), s.expect("E_EVENT_MISSING", notesOutcome))
	add("twin-notes-order-g1-o4", "indeterminate",
		"RFC-0005 §11.3, §13: permutation twin of notes-order-g1-o4 (events reversed); identical result, E_EVENT_MISSING.",
		inv(), s.bytes(reversed(plus(e6v3, dangling)), ags(b2full)), s.expect("E_EVENT_MISSING", notesOutcome))
	// An INVALID bundle with two defects reports the first in array order
	// (§13): the only field a permutation can change.
	badSchema := g.signEvent("bob", set(e3.payload, "kind", S("accept")))
	badSig := e2.withEnv(set(g.signEvent("mallory", e2.payload).env, "signature.key", S(g.did("bob"))))
	add("order-invalid-schema-first", "invalid",
		"RFC-0005 §13: two defective events, a schema violation listed before a forged signature; the first in array order is reported (E_SCHEMA).",
		inv(), s.bytes([]nev{e1, badSchema, badSig}, ags(b2draft)), expNegInvalid("E_SCHEMA"))
	add("order-invalid-signature-first", "invalid",
		"RFC-0005 §13: the same two defective events in the other order (E_SIGNATURE): with several defects, error depends on the array order.",
		inv(), s.bytes([]nev{e1, badSig, badSchema}, ags(b2draft)), expNegInvalid("E_SIGNATURE"))

	// ------------------------------------------------------------------
	// Limits (§7.1, §6.1, §5.1, §7.3), all within 1 MiB.
	// ------------------------------------------------------------------
	chain := plus()
	for i := 0; len(chain) < negotiation.MaxEvents+1; i++ {
		chain = append(chain, s.join("alice", fmt.Sprintf("2026-12-08T10:%02d:%02dZ", i/60, i%60), nil, chain[len(chain)-1]))
	}
	add("limit-256-events", "valid",
		"RFC-0005 §7.1: 256 events (the MVP and 251 repeated joins by alice, each citing the previous one; duplicate joins are admitted with no further effect). VALID, RESOLVED, heads [the last join].",
		inv(), s.bytes(chain[:256], ags(b2full)), s.expect("", resolved([]nev{chain[255]}, nil, nil, v2Cand(accepted, v2Valid))))
	add("limit-257-events", "invalid",
		"RFC-0005 B2: 257 events (E_SCHEMA).", inv(), s.bytes(chain, ags(b2full)), expNegInvalid("E_SCHEMA"))
	drafts := ags(b2full)
	props := []nev{}
	draftCands := []candExp{v2Cand(accepted, v2Valid)}
	for i := 1; len(drafts) < negotiation.MaxEmbedded+1; i++ {
		d := g.agr003(v1, fmt.Sprintf("limit %02d", i)).Value()
		vid := agreement.VersionID(d)
		p := s.propose("alice", fmt.Sprintf("2026-12-08T09:%02d:00Z", 20+i), vid, nil, e5)
		drafts = append(drafts, agreement.Bundle(d))
		props = append(props, p)
		draftCands = append(draftCands, g.cand(candSpec{v: vid, props: []nev{p}, participants: ab, status: pending,
			result: rp(expIndet("E_CONSENT_MISSING", vid, []string{g.did("alice"), g.did("bob")}))}))
	}
	add("limit-16-agreements", "valid",
		"RFC-0005 §7.1: 16 embedded bundles (V2 and 15 drafts among alice and bob, each proposed by alice). VALID; V2 ACCEPTED, 15 PENDING candidates; PARTIALLY_RESOLVED.",
		inv(), s.bytes(plus(props[:15]...), drafts[:16]),
		s.expect("", outcome{state: stPartial, members: abc, heads: props[:15], cands: draftCands[:16]}))
	add("limit-17-agreements", "invalid",
		"RFC-0005 B2: 17 embedded bundles (E_SCHEMA).", inv(), s.bytes(plus(props...), drafts), expNegInvalid("E_SCHEMA"))
	var fan []nev
	for i := 0; i < negotiation.MaxPrev; i++ {
		fan = append(fan, s.join("alice", fmt.Sprintf("2026-12-08T09:30:%02dZ", i), nil, e5))
	}
	wide := s.invite("bob", tm(40), "mallory", e3, fan[:16]...)
	add("limit-16-prev", "valid",
		"RFC-0005 §6.1: bob's invite cites 16 parents (16 concurrent joins by alice after e5). VALID, RESOLVED, heads [the invite].",
		inv(), s.bytes(append(plus(fan...), wide), ags(b2full)), s.expect("", resolved([]nev{wide}, nil, nil, v2Cand(accepted, v2Valid))))
	fan17 := append(append([]nev{}, fan...), s.join("alice", "2026-12-08T09:30:59Z", nil, e5))
	add("limit-17-prev", "invalid",
		"RFC-0005 §6.1, V1: bob's invite cites 17 parents (E_SCHEMA).",
		inv(), s.bytes(append(plus(fan17...), s.invite("bob", tm(40), "mallory", e3, fan17...)), ags(b2full)), expNegInvalid("E_SCHEMA"))
	many := g.mvpGenesis(v1)
	for i := 0; len(many.Founders) < negotiation.MaxFounders+1; i++ {
		many.Founders = append(many.Founders, extraDID(fmt.Sprintf("founder-%02d", i)))
	}
	f32 := many
	f32.Founders = many.Founders[:32]
	s32 := g.scenario(f32.Value())
	s32e := s32.mvpEvents(v2)
	add("limit-32-founders", "valid",
		"RFC-0005 §5.1: 32 founders (alice, bob and 30 others who never join). The MVP under that genesis: VALID, RESOLVED.",
		inv("NEG-002"), s32.bytes(s32e, ags(b2full)),
		s32.expect("", outcome{state: stResolved, members: abc, heads: []nev{s32e[4]},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{s32e[2]}, participants: abc, status: accepted, result: v2Valid})}}))
	s33 := g.scenario(many.Value())
	add("limit-33-founders", "invalid",
		"RFC-0005 §5.1, N1: 33 founders (E_SCHEMA).", inv(), s33.bytes(s33.mvpEvents(v2), ags(b2full)), expNegInvalid("E_SCHEMA"))
	bl := g.scopedLink("bob", "agent-b", "counterparty", "agr-002 bob", []string{v2})
	b2deep := agreement.BundleWith(a2, vals(aliceD, g.dconsent(a2, "bob", "counterparty", "agent-b", bl.link.id), charlieC2),
		vals(dl.link.env, bl.link.env), vals(dl.status, bl.status))
	add("limit-deepest-embedded", "valid",
		"RFC-0005 §7.3: the deepest legal warded/0.8 RFC-0004 bundle without a lineage and without key events (depth 5: bundle, delegations, envelope, payload, validity) embedded at depth 7: V2 with alice's and bob's consents delegated (agent-a, agent-b). Its candidate result equals its standalone result: VALID with two authority entries in participants order.",
		inv("NEG-004"), s.bytes(mvp, ags(b2deep)),
		s.expect("", resolved([]nev{e5}, nil, nil, v2Cand(accepted, rp(withAuth(expValid(v2, "WITHIN_VALIDITY"), "fresh", dl.entry, bl.entry))))))

	// ------------------------------------------------------------------
	// P1: the remaining warded-json-v1 codes on a negotiation bundle
	// (RFC-0005 §15, §20: one vector per verdict code). Appended last so
	// that the numbering of the vectors above is unchanged.
	// ------------------------------------------------------------------
	p1Base := s.bytes([]nev{e1, e2}, nil)
	add("p1-size", "invalid",
		"RFC-0005 P1 / RFC-0006 §2.1 rule 1: a negotiation bundle padded with whitespace to 1,048,577 bytes is E_SIZE.",
		inv(), append(append([]byte{}, p1Base...), []byte(strings.Repeat(" ", canonical.MaxSize+1-len(p1Base)))...), expNegInvalid("E_SIZE"))
	add("p1-utf8", "invalid",
		"RFC-0005 P1 / RFC-0006 §2.1 rule 2: an FF byte inside the genesis title is E_UTF8.",
		inv(), replaceOnce(p1Base, `"Calendar coordination with Charlie"`, "\"Calendar\xffcoordination with Charlie\""), expNegInvalid("E_UTF8"))
	add("p1-json", "invalid",
		"RFC-0005 P1 / RFC-0006 §2.1 rule 3: a doubled comma is E_JSON.",
		inv(), replaceOnce(p1Base, `"type": "warded.negotiation-bundle",`, `"type": "warded.negotiation-bundle",,`), expNegInvalid("E_JSON"))
	add("p1-string", "invalid",
		"RFC-0005 P1 / RFC-0006 §2.1: a lone surrogate \\ud800 in the genesis title is E_STRING.",
		inv(), replaceOnce(p1Base, `"Calendar coordination with Charlie"`, "\"Calendar \\ud800coordination with Charlie\""), expNegInvalid("E_STRING"))
	add("p1-number", "invalid",
		"RFC-0005 P1 / RFC-0006 §2.2: an extra bundle member with the value 1.0 is E_NUMBER, checked before the schema (B2).",
		inv(), replaceOnce(p1Base, `"type": "warded.negotiation-bundle",`, `"type": "warded.negotiation-bundle", "x": 1.0,`), expNegInvalid("E_NUMBER"))

	// ------------------------------------------------------------------
	// Further precedence, admission-order, O3, V4 and limit cases
	// (RFC-0005 §20). Appended after the P1 vectors so that the numbering
	// of the vectors above is unchanged.
	// ------------------------------------------------------------------

	// Status precedence (§10.2): UNATTRIBUTED (rule 2) before WITHDRAWN
	// (rule 3) and REJECTED (rule 4); WITHDRAWN before REJECTED.
	add("status-withdrawn-over-rejected", "valid",
		"RFC-0005 §10.2 rules 3–4: the MVP with the draft; charlie, a participant, rejects e3 and bob withdraws e3, both after e5. V2 has rejected_by [charlie] and withdrawn true; rule 3 comes first, so V2 is WITHDRAWN, not REJECTED; NO_AGREEMENT.",
		inv("NEG-011"), s.bytes(plus(charlieReject, withdrawE3), ags(b2draft)),
		s.expect("", outcome{state: stNoAgree, members: abc, heads: []nev{charlieReject, withdrawE3},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, rejectedBy: []string{"charlie"}, withdrawn: true, status: withdrawnSt, result: v2Draft})}}))
	withdrawUnattr := s.withdraw("bob", tm(16), e3, e3)
	add("status-unattributed-over-withdrawn", "adversarial",
		"RFC-0005 §10.2 rules 2–3: e1, e2, e3 with the V2 bundle holding all three consents (VALID inner); charlie never joins; bob withdraws e3. withdrawn true, but rule 2 comes first: V2 is UNATTRIBUTED with unadmitted [charlie]; UNDER_DISCUSSION.",
		inv("AN-003"), s.bytes([]nev{e1, e2, e3, withdrawUnattr}, ags(b2full)),
		s.expect("", outcome{state: stDiscussion, members: ab, heads: []nev{withdrawUnattr},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, unadmitted: []string{"charlie"}, withdrawn: true, status: unattributed, result: v2Valid})}}))
	aliceRejectUnattr := s.reject("alice", tm(16), e3, "", e3)
	add("status-unattributed-over-rejected", "adversarial",
		"RFC-0005 §10.2 rules 2 and 4: e1, e2, e3 with the V2 bundle holding all three consents (VALID inner); charlie never joins; alice, a participant, rejects e3. rejected_by [alice], but rule 2 comes first: V2 is UNATTRIBUTED with unadmitted [charlie]; UNDER_DISCUSSION.",
		inv("AN-003", "NEG-011"), s.bytes([]nev{e1, e2, e3, aliceRejectUnattr}, ags(b2full)),
		s.expect("", outcome{state: stDiscussion, members: ab, heads: []nev{aliceRejectUnattr},
			cands: []candExp{g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, unadmitted: []string{"charlie"}, rejectedBy: []string{"alice"}, status: unattributed, result: v2Valid})}}))

	// O3 counts every well-formed propose, usable and resolved or not.
	unusableV3 := algX(s.propose("alice", tm(20), v3, nil, e5))
	add("o3-unusable-propose", "indeterminate",
		`RFC-0005 O3, V6: the only propose naming V3 has signature alg "X" (well-formed, unusable); the V3 draft is embedded. O3 passes (an unusable propose counts), V3 is not a candidate and is listed in ignored_agreements. INDETERMINATE E_UNSUPPORTED_ALG, RESOLVED, heads [e5].`,
		inv(), s.bytes(plus(unusableV3), ags(b2full, b3draft)),
		s.expect("E_UNSUPPORTED_ALG", resolved([]nev{e5}, nil, []string{v3}, v2Cand(accepted, v2Valid))))
	unresolvedV3 := s.propose("alice", tm(20), v3, nil, e5, nev{id: fillerID("dangling propose prev")})
	add("o3-unresolved-propose", "indeterminate",
		"RFC-0005 O3, G1: the only propose naming V3 cites e5 and a dangling prev (well-formed, unresolved); the V3 draft is embedded. O3 passes (an unresolved propose counts), V3 is not a candidate and is listed in ignored_agreements. INDETERMINATE E_EVENT_MISSING, RESOLVED, heads [e5].",
		inv(), s.bytes(plus(unresolvedV3), ags(b2full, b3draft)),
		s.expect("E_EVENT_MISSING", resolved([]nev{e5}, nil, []string{v3}, v2Cand(accepted, v2Valid))))

	// Identifier syntax (RFC-0002 §3 rules 1–4) is N1/V1, E_SCHEMA, not E_KEY.
	webFounder := g.mvpGenesis(v1)
	webFounder.Founders = []string{g.did("alice"), "did:web:example.com"}
	schema("schema-founder-not-did-key", `RFC-0005 N1: the second founder is "did:web:example.com" (RFC-0002 §3 rules 1–4 fail: N1, not N3 E_KEY)`,
		pretty(negotiation.Bundle(webFounder.Value(), nil, nil)))
	schema("schema-invitee-not-did-key", `RFC-0005 V1: alice's correctly signed invite names the invitee "did:web:example.com" (RFC-0002 §3 rules 1–4 fail: V1, not V3 E_KEY)`,
		s.bytes([]nev{e1, e2, e3, g.signEvent("alice", set(e4.payload, "invitee", S("did:web:example.com")))}, ags(b2draft)))
	schema("schema-bundle-spec-not-string", "RFC-0005 B1: the negotiation bundle spec is the number 4 (not a string: E_SCHEMA, not an E_UNSUPPORTED_SPEC halt)",
		pretty(set(s.value([]nev{e1, e2}, nil), "spec", canonical.Int(4))))

	// Member(a, e) needs an admitted join (§8): an inert join does not count.
	malloryAfterInertJoin := s.propose("mallory", tm(21), v3, nil, malloryJoin)
	add("inert-not-member-after-inert-join", "adversarial",
		"RFC-0005 §8 Member, §9.7: mallory joins without an invite (inert E_NOT_INVITED), then proposes V3 with prev [that join]; the V3 draft is embedded. An inert join never makes its actor a member, so the propose is inert E_NOT_MEMBER and V3 is listed in ignored_agreements; RESOLVED.",
		inv("NEG-001"), s.bytes(plus(malloryJoin, malloryAfterInertJoin), ags(b2full, b3draft)),
		s.expect("", resolved([]nev{malloryAfterInertJoin}, []inertSpec{{malloryJoin, "E_NOT_INVITED"}, {malloryAfterInertJoin, "E_NOT_MEMBER"}}, []string{v3}, v2Cand(accepted, v2Valid))))

	// G2 check 2 needs an admitted event of the right kind.
	rejectNamesInvite := s.reject("charlie", tm(20), e4, "", e5)
	add("inert-causality-reject-names-invite", "adversarial",
		"RFC-0005 §9.7 check 2: charlie's reject names e4 (an admitted invite in its causal past, not a propose) as its proposal. Inert E_CAUSALITY; rejected_by stays []; RESOLVED.",
		inv(), s.bytes(plus(rejectNamesInvite), ags(b2full)),
		s.expect("", resolved([]nev{rejectNamesInvite}, []inertSpec{{rejectNamesInvite, "E_CAUSALITY"}}, nil, v2Cand(accepted, v2Valid))))

	// G2 check order (§9.7): the first failing check gives the code.
	malloryOrigin := s.propose("mallory", tm(20), v1, nil, e5)
	add("inert-order-not-member-before-origin", "adversarial",
		"RFC-0005 §9.7 checks 1 and 5: mallory, not a member, proposes V1 (listed in genesis.origin), with AGR-001's bundle embedded. Check 1 fails first: inert E_NOT_MEMBER, not E_ORIGIN_PROPOSED; V1 is listed in ignored_agreements; RESOLVED.",
		inv("NEG-001", "NEG-006"), s.bytes(plus(malloryOrigin), ags(b2full, b1)),
		s.expect("", resolved([]nev{malloryOrigin}, []inertSpec{{malloryOrigin, "E_NOT_MEMBER"}}, []string{v1}, v2Cand(accepted, v2Valid))))
	malloryRejectNoPast := s.reject("mallory", tm(20), e3, "", e2)
	add("inert-order-not-member-before-causality", "adversarial",
		"RFC-0005 §9.7 checks 1 and 2: mallory, not a member, rejects e3 with prev [e2], so e3 is not in its causal past either. Check 1 fails first: inert E_NOT_MEMBER, not E_CAUSALITY; heads [e5, the reject]; RESOLVED.",
		inv("NEG-001"), s.bytes(plus(malloryRejectNoPast), ags(b2full)),
		s.expect("", resolved([]nev{e5, malloryRejectNoPast}, []inertSpec{{malloryRejectNoPast, "E_NOT_MEMBER"}}, nil, v2Cand(accepted, v2Valid))))
	selfInviteNoPast := s.invite("alice", tm(20), "alice", e3, e1)
	add("inert-order-causality-before-self-invite", "adversarial",
		"RFC-0005 §9.7 checks 2 and 3: alice (a member through e1) invites herself for e3 with prev [e1], so e3 is not in its causal past. Check 2 fails first: inert E_CAUSALITY, not E_SELF_INVITE; heads [e5, the invite]; RESOLVED.",
		inv(), s.bytes(plus(selfInviteNoPast), ags(b2full)),
		s.expect("", resolved([]nev{e5, selfInviteNoPast}, []inertSpec{{selfInviteNoPast, "E_CAUSALITY"}}, nil, v2Cand(accepted, v2Valid))))
	countersNoPast := s.propose("alice", tm(20), v3, &e3, e1)
	add("inert-causality-counters-not-in-past", "adversarial",
		"RFC-0005 §9.7 check 2: alice (a member through e1) proposes V3 with counters e3 and prev [e1], so the countered proposal is not in its causal past. Inert E_CAUSALITY; V3 is not a candidate; heads [e5, the propose]; RESOLVED.",
		inv(), s.bytes(plus(countersNoPast), ags(b2full)),
		s.expect("", resolved([]nev{e5, countersNoPast}, []inertSpec{{countersNoPast, "E_CAUSALITY"}}, nil, v2Cand(accepted, v2Valid))))

	// V4: a later copy of an event fails E_DUPLICATE_EVENT even when the
	// first copy was only noted at V6; a first copy with a forged
	// signature fails with its own code.
	add("duplicate-event-first-copy-alg-x", "adversarial",
		`RFC-0005 V4, V6: charlie's join e5 appears twice, first with signature alg "X" (noted at V6, the run continues), then the valid copy. The later copy fails at V4 (E_DUPLICATE_EVENT).`,
		inv(), s.bytes([]nev{e1, e2, e3, e4, algX(e5), e5}, ags(b2full)), expNegInvalid("E_DUPLICATE_EVENT"))
	forgedE5 := e5.withEnv(set(g.signEvent("mallory", e5.payload).env, "signature.key", S(g.did("charlie"))))
	add("duplicate-event-first-copy-forged", "adversarial",
		"RFC-0005 V4, V8: charlie's join e5 appears twice, first with mallory's signature labelled with charlie's key, then the valid copy. The first copy fails at V8 before V4 reaches the second (E_SIGNATURE).",
		inv(), s.bytes([]nev{e1, e2, e3, e4, forgedE5, e5}, ags(b2full)), expNegInvalid("E_SIGNATURE"))

	// Genesis limits (§5.1), each with one item past it.
	limitGenesis := func(name, desc string, mod func(*negotiation.Genesis), valid bool) {
		gl := g.mvpGenesis(v1)
		mod(&gl)
		sl := g.scenario(gl.Value())
		ev := sl.mvpEvents(v2)
		if !valid {
			add(name, "invalid", desc+" (E_SCHEMA).", inv(), sl.bytes(ev, ags(b2full)), expNegInvalid("E_SCHEMA"))
			return
		}
		add(name, "valid", desc+". The MVP under that genesis: VALID, RESOLVED.", inv(), sl.bytes(ev, ags(b2full)),
			sl.expect("", outcome{state: stResolved, members: abc, heads: []nev{ev[4]},
				cands: []candExp{g.cand(candSpec{v: v2, props: []nev{ev[2]}, participants: abc, status: accepted, result: v2Valid})}}))
	}
	originN := func(n int) func(*negotiation.Genesis) {
		return func(gl *negotiation.Genesis) {
			gl.Origin = append([]string{v1}, fillers("limit origin", n-1)...)
		}
	}
	nonceN := func(n int) func(*negotiation.Genesis) {
		return func(gl *negotiation.Genesis) {
			var b []byte
			for i := 0; len(b) < n; i++ {
				b = append(b, nonce(fmt.Sprintf("limit nonce %d", i))...)
			}
			gl.Nonce = b[:n]
		}
	}
	limitGenesis("limit-16-origin", "RFC-0005 §5.1: genesis origin with 16 entries (AGR-001 and 15 other agreement_ids)", originN(16), true)
	limitGenesis("limit-17-origin", "RFC-0005 §5.1, N1: genesis origin with 17 entries", originN(17), false)
	limitGenesis("limit-64-byte-nonce", "RFC-0005 §5.1: a genesis nonce decoding to 64 bytes", nonceN(64), true)
	limitGenesis("limit-65-byte-nonce", "RFC-0005 §5.1, N1: a genesis nonce decoding to 65 bytes", nonceN(65), false)
	limitGenesis("limit-256-byte-title", "RFC-0005 §5.1: a genesis title of 256 bytes",
		func(gl *negotiation.Genesis) { gl.Title = strings.Repeat("t", 256) }, true)
	limitGenesis("limit-257-byte-title", "RFC-0005 §5.1, N1: a genesis title of 257 bytes",
		func(gl *negotiation.Genesis) { gl.Title = strings.Repeat("t", 257) }, false)
	limitGenesis("limit-4096-byte-intent", "RFC-0005 §5.1: a genesis intent of 4096 bytes",
		func(gl *negotiation.Genesis) { gl.Intent = strings.Repeat("i", 4096) }, true)
	limitGenesis("limit-4097-byte-intent", "RFC-0005 §5.1, N1: a genesis intent of 4097 bytes",
		func(gl *negotiation.Genesis) { gl.Intent = strings.Repeat("i", 4097) }, false)

	// ------------------------------------------------------------------
	// warded/0.4, an earlier version, is unsupported (RFC-0005 §21.1).
	// Appended after every earlier vector so that their numbering is
	// unchanged.
	// ------------------------------------------------------------------
	add("unsupported-spec-warded-0-4", "indeterminate",
		`RFC-0005 B1, §21.1: the MVP negotiation bundle with bundle spec "warded/0.4" (an earlier version) halts with E_UNSUPPORTED_SPEC; negotiation_id and everything else null.`,
		inv(), pretty(set(s.value(mvp, ags(b2full)), "spec", S("warded/0.4"))), expNegHalt("E_UNSUPPORTED_SPEC", ""))
	add("unreferenced-agreement-warded-0-4", "adversarial",
		"RFC-0005 O3, §17 consent smuggling: a well-formed warded/0.4 bundle (agreement and consents warded/0.4) is embedded with no propose or declare-conflict naming its vid (E_UNREFERENCED_AGREEMENT), although its own run would halt at RFC-0004 B1.",
		inv(), s.bytes(mvp, ags(b2full, g.respecBundle(g.agr003(v1, "smuggled 0-4"), "warded/0.4"))), expNegInvalid("E_UNREFERENCED_AGREEMENT"))
	b2x04 := g.respecBundle(g.agr002(v1), "warded/0.4")
	agr04, _ := b2x04.Get("agreement")
	v04 := agreement.VersionID(agr04)
	s04 := s.mvpEvents(v04)
	add("proposed-warded-0-4-bundle", "adversarial",
		"RFC-0005 §10.1, §9.8, §21.1: e3 proposes the vid of a warded/0.4 bundle whose agreement is warded/0.4 (AGR-002's content under warded/0.4, all consents). Outer VALID; the candidate is PENDING with inner INDETERMINATE E_UNSUPPORTED_SPEC; participants, unadmitted, version and agreement_id null (the agreement fails RFC-0004 A1), amends_origin false.",
		inv(), s.bytes(s04, ags(b2x04)),
		s.expect("", discussion([]nev{s04[4]}, nil, nil, g.cand(candSpec{v: v04, props: []nev{s04[2]}, status: pending, result: rp(expIndet("E_UNSUPPORTED_SPEC", "", nil))}))))
	schemaEv("schema-event-spec-0-4", `RFC-0005 §4, V1, §21.4: e3 with spec "warded/0.4" inside a warded/0.8 negotiation bundle`, "bob", set(e3.payload, "spec", S("warded/0.4")))

	vs = append(vs, g.m4NegotiationVectors()...)

	// ------------------------------------------------------------------
	// warded/0.5, an earlier version, is unsupported (RFC-0005 §21.1).
	// Added by warded/0.6 after every earlier vector so that their
	// numbering is unchanged; the M2b vectors follow.
	// ------------------------------------------------------------------
	add("unsupported-spec-warded-0-5", "indeterminate",
		`RFC-0005 B1, §21.1: the MVP negotiation bundle with bundle spec "warded/0.5" (an earlier version) halts with E_UNSUPPORTED_SPEC; negotiation_id and everything else null.`,
		inv(), pretty(set(s.value(mvp, ags(b2full)), "spec", S("warded/0.5"))), expNegHalt("E_UNSUPPORTED_SPEC", ""))
	add("unreferenced-agreement-warded-0-5", "adversarial",
		"RFC-0005 O3, §17 consent smuggling: a well-formed warded/0.5 bundle (agreement and consents warded/0.5) is embedded with no propose or declare-conflict naming its vid (E_UNREFERENCED_AGREEMENT), although its own run would halt at RFC-0004 B1.",
		inv(), s.bytes(mvp, ags(b2full, g.respecBundle(g.agr003(v1, "smuggled 0-5"), "warded/0.5"))), expNegInvalid("E_UNREFERENCED_AGREEMENT"))
	b2x05 := g.respecBundle(g.agr002(v1), "warded/0.5")
	agr05, _ := b2x05.Get("agreement")
	v05 := agreement.VersionID(agr05)
	s05 := s.mvpEvents(v05)
	add("proposed-warded-0-5-bundle", "adversarial",
		"RFC-0005 §10.1, §9.8, §21.1: e3 proposes the vid of a warded/0.5 bundle whose agreement is warded/0.5 (AGR-002's content under warded/0.5, all consents). Outer VALID; the candidate is PENDING with inner INDETERMINATE E_UNSUPPORTED_SPEC; participants, unadmitted, version and agreement_id null (the agreement fails RFC-0004 A1), amends_origin false.",
		inv(), s.bytes(s05, ags(b2x05)),
		s.expect("", discussion([]nev{s05[4]}, nil, nil, g.cand(candSpec{v: v05, props: []nev{s05[2]}, status: pending, result: rp(expIndet("E_UNSUPPORTED_SPEC", "", nil))}))))
	schemaEv("schema-event-spec-0-5", `RFC-0005 §4, V1, §21.3: e3 with spec "warded/0.5" (an earlier version) inside a warded/0.8 negotiation bundle`, "bob", set(e3.payload, "spec", S("warded/0.5")))

	vs = append(vs, g.kelNegVectors()...)

	// ------------------------------------------------------------------
	// warded/0.6, then the previous version, is unsupported (RFC-0005 §21.1).
	// Added by warded/0.7 after every earlier vector so that their
	// numbering is unchanged; the M5 vector follows.
	// ------------------------------------------------------------------
	add("unsupported-spec-warded-0-6", "indeterminate",
		`RFC-0005 B1, §21.1: the MVP negotiation bundle with bundle spec "warded/0.6" (an earlier version) halts with E_UNSUPPORTED_SPEC; negotiation_id and everything else null.`,
		inv(), pretty(set(s.value(mvp, ags(b2full)), "spec", S("warded/0.6"))), expNegHalt("E_UNSUPPORTED_SPEC", ""))
	add("unreferenced-agreement-warded-0-6", "adversarial",
		"RFC-0005 O3, §17 consent smuggling: a well-formed warded/0.6 bundle (agreement and consents warded/0.6) is embedded with no propose or declare-conflict naming its vid (E_UNREFERENCED_AGREEMENT), although its own run would halt at RFC-0004 B1.",
		inv(), s.bytes(mvp, ags(b2full, g.respecBundle(g.agr003(v1, "smuggled 0-6"), "warded/0.6"))), expNegInvalid("E_UNREFERENCED_AGREEMENT"))
	b2x06 := g.respecBundle(g.agr002(v1), "warded/0.6")
	agr06, _ := b2x06.Get("agreement")
	v06 := agreement.VersionID(agr06)
	s06 := s.mvpEvents(v06)
	add("proposed-warded-0-6-bundle", "adversarial",
		"RFC-0005 §10.1, §9.8, §21.1: e3 proposes the vid of a warded/0.6 bundle whose agreement is warded/0.6 (AGR-002's content under warded/0.6, all consents). Outer VALID; the candidate is PENDING with inner INDETERMINATE E_UNSUPPORTED_SPEC; participants, unadmitted, version and agreement_id null (the agreement fails RFC-0004 A1), amends_origin false.",
		inv(), s.bytes(s06, ags(b2x06)),
		s.expect("", discussion([]nev{s06[4]}, nil, nil, g.cand(candSpec{v: v06, props: []nev{s06[2]}, status: pending, result: rp(expIndet("E_UNSUPPORTED_SPEC", "", nil))}))))
	schemaEv("schema-event-spec-0-6", `RFC-0005 §4, V1, §21.2: e3 with spec "warded/0.6" (an earlier version) inside a warded/0.8 negotiation bundle`, "bob", set(e3.payload, "spec", S("warded/0.6")))

	vs = append(vs, g.m5NegotiationVectors()...)

	// ------------------------------------------------------------------
	// warded/0.7, the previous version, is unsupported (RFC-0005 §21.1):
	// the continuity set of RFC-0004 §4.1 covers agreements only. Added by
	// warded/0.8 after every earlier vector, then the continuity vectors.
	// ------------------------------------------------------------------
	add("unsupported-spec-warded-0-7", "indeterminate",
		`RFC-0005 B1, §21.1: the MVP negotiation bundle with bundle spec "warded/0.7" (the previous version, whose agreements are in the continuity set of RFC-0004 §4.1) halts with E_UNSUPPORTED_SPEC; negotiation_id and everything else null.`,
		inv(), pretty(set(s.value(mvp, ags(b2full)), "spec", S(fixturesSpec))), expNegHalt("E_UNSUPPORTED_SPEC", ""))
	add("unreferenced-agreement-warded-0-7", "adversarial",
		"RFC-0005 O3, §17 consent smuggling: a well-formed warded/0.7 bundle (agreement and consents warded/0.7; the agreement is in the continuity set of RFC-0004 §4.1, the consents are not) is embedded with no propose or declare-conflict naming its vid (E_UNREFERENCED_AGREEMENT), although its own run would halt at RFC-0004 B1.",
		inv(), s.bytes(mvp, ags(b2full, g.respecBundle(g.agr003(v1, "smuggled 0-7"), fixturesSpec))), expNegInvalid("E_UNREFERENCED_AGREEMENT"))
	schemaEv("schema-event-spec-0-7", `RFC-0005 §4, V1, §21.1: e3 with spec "warded/0.7" (the previous version: the continuity set of RFC-0004 §4.1 covers agreements, not events) inside a warded/0.8 negotiation bundle`, "bob", set(e3.payload, "spec", S(fixturesSpec)))
	vs = append(vs, g.continuityNegotiationVectors()...)
	vs = append(vs, g.witnessNegotiationVectors()...)
	vs = append(vs, g.historyNegotiationVectors()...)
	vs = append(vs, g.crossNegotiationVectors()...)
	vs = append(vs, g.reviewNegotiationVectors()...)
	for i := range vs {
		if vs[i].usageError {
			continue
		}
		defaultSnapshots(&vs[i].exp.KeySnapshots, vs[i].exp.Identities, vs[i].history, "negotiation "+vs[i].name)
		for j := range vs[i].exp.Candidates {
			if r := vs[i].exp.Candidates[j].Result; r != nil {
				defaultFreshness(r, vs[i].history.with(vs[i].bundle), "negotiation "+vs[i].name)
				defaultSnapshots(&r.KeySnapshots, r.Identities, vs[i].history, "negotiation "+vs[i].name+" (candidate)")
			}
		}
	}
	return vs
}

// mvpEvents builds e1–e5 of the MVP scenario under this genesis.
func (s *negScenario) mvpEvents(vid string) []nev {
	e1 := s.join("alice", tm(11), nil)
	e2 := s.join("bob", tm(12), nil)
	e3 := s.propose("bob", tm(13), vid, nil, e1, e2)
	e4 := s.invite("alice", tm(14), "charlie", e3, e3)
	e5 := s.join("charlie", tm(15), &e4, e4)
	return []nev{e1, e2, e3, e4, e5}
}

// extraDID is the did:key of a deterministic key (seed derived like the
// test identities) that signs nothing; it is not listed in keys.json.
func extraDID(label string) string {
	sk := ed25519.NewKeyFromSeed(testSeed(label))
	return identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey))
}

func hexOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
