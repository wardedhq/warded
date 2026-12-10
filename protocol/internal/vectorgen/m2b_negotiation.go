// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"fmt"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/negotiation"
)

// withNegKeys returns the non-halted negotiation result e with
// key_revocation kr, the identity reports ids and the key_basis entries
// bs (RFC-0005 §11.3).
func withNegKeys(e negExpected, kr string, ids []idReport, bs ...basisEntry) negExpected {
	e.KeyRevocation = kr
	e.Identities = reports(ids...)
	e.KeyBasis = bases(bs...)
	return e
}

// kelNegVectors returns the M2b negotiation vectors (testvectors/README.md,
// "Required coverage for M2b", negotiations). Every expected result is
// written by hand from RFC-0005 §9–§11, RFC-0004 and RFC-0002 §7; only
// identifiers are computed. Unless stated otherwise: the M3 scenario with
// alice-w in place of alice (AGR-001 and AGR-002 with alice-w, a new
// genesis whose founders are alice-w and bob), alice-w's events signed by
// alice-op-1, her inception in the outer key_events and in the embedded
// bundle of AGR-002, whose consents are all self-signed.
func (g *gen) kelNegVectors() []negVector {
	var vs []negVector
	add := func(name, category, desc string, inv []string, bundle []byte, exp negExpected) {
		vs = append(vs, negVector{name: name, desc: desc, category: category, invariants: inv, at: verifyAt, bundle: bundle, exp: exp})
	}
	inv := func(ids ...string) []string { return ids }
	sig := func(ks ...string) []string { return ks }
	rots := func(from, to int) []string { return names("alice-rot-", from, to) }
	aw, bobW := g.did("alice-w"), g.did("bob-w")
	k := g.alice()
	binc := g.incs["bob-w"]
	one := func(r idReport) []idReport { return []idReport{r} }
	r0 := one(g.report(k.inc, -1))
	rH := one(g.report(k.r1h, -1, "alice-op-1"))
	rFork := one(g.report(k.inc, 1))
	sup := g.basis("alice-w", "alice-op-1", "superseded")

	// AGR-001 and AGR-002 with alice-w in place of alice.
	a1A := g.agr001()
	a1A.Nonce = nonce("agr-001 alice-w")
	a1A.Participants[0].Actor = aw
	v1 := agreement.VersionID(a1A.Value())
	a2A := g.agr002(v1)
	a2A.Nonce = nonce("agr-002 alice-w")
	a2A.Participants[0].Actor = aw
	a2 := a2A.Value()
	v2 := agreement.VersionID(a2)
	b2With := func(kes ...kev) canonical.Value { return agreement.WithKeyEvents(g.fullBundle(a2), kenvs(kes...)) }
	b2 := b2With(k.inc)
	v2Res := func(ids []idReport, bs ...basisEntry) *expected {
		return rp(withKeys(expValid(v2, "WITHIN_VALIDITY"), keyRevocation, ids, bs...))
	}
	v2Valid := v2Res(r0)

	// The genesis nonce is chosen so that alice-w's join e1 sorts before
	// her invite e4: kel-v9-two-codes keeps its first code,
	// E_KEY_COMPROMISED, at every re-mint (testvectors/README.md, "first
	// codes"). The first label tried is the one of warded/0.6 and
	// warded/0.7.
	gen := g.mvpGenesis(v1)
	gen.Founders = []string{aw, g.did("bob")}
	var s *negScenario
	var e1, e2, e3, e4 nev
	for i := 0; ; i++ {
		label := "negotiation mvp alice-w"
		if i > 0 {
			label = fmt.Sprintf("negotiation mvp alice-w %d", i)
		}
		gen.Nonce = nonce(label)
		s = g.scenario(gen.Value())
		e1 = s.join("alice-w", tm(11), nil)
		e2 = s.join("bob", tm(12), nil)
		e3 = s.propose("bob", tm(13), v2, nil, e1, e2)
		e4 = s.invite("alice-w", tm(14), "charlie", e3, e3)
		if e1.id < e4.id {
			break
		}
	}
	e5 := s.join("charlie", tm(15), &e4, e4)
	mvp := []nev{e1, e2, e3, e4, e5}
	// by re-signs an event with another key: same payload, same event_id.
	by := func(e nev, key string) nev { return e.withEnv(negotiation.Sign(e.payload, g.actors[key].sk)) }
	ags := func(b ...canonical.Value) []canonical.Value { return append([]canonical.Value{}, b...) }
	// nb renders the negotiation bundle with the outer key_events kes.
	nb := func(events []nev, agreements []canonical.Value, kes ...canonical.Value) []byte {
		return pretty(agreement.WithKeyEvents(s.value(events, agreements), kes))
	}
	abc := []string{"alice-w", "bob", "charlie"}
	v2Cand := func(status string, result *expected, unadmitted []string, rejectedBy ...string) candExp {
		return g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, unadmitted: unadmitted, rejectedBy: rejectedBy, status: status, result: result})
	}
	resolved := func(heads []nev, inert []inertSpec, cands ...candExp) outcome {
		return outcome{state: stResolved, members: abc, heads: heads, inert: inert, cands: cands}
	}
	mvpOutcome := resolved([]nev{e5}, nil, v2Cand(accepted, v2Valid, nil))
	// unestablished is the outcome when the events of alice-w are not
	// established (both noted at V9): she is not a member, her invite is
	// neither admitted nor inert, charlie's join is inert E_NOT_INVITED,
	// and V2 is UNATTRIBUTED (unadmitted alice-w and charlie).
	unestablished := outcome{state: stDiscussion, members: []string{"bob"}, heads: []nev{e5},
		inert: []inertSpec{{e5, "E_NOT_INVITED"}}, cands: []candExp{v2Cand(unattributed, v2Valid, []string{"alice-w", "charlie"})}}
	// inviteNoted is the outcome when only alice-w's invite is noted at V9.
	inviteNoted := outcome{state: stDiscussion, members: []string{"alice-w", "bob"}, heads: []nev{e5},
		inert: []inertSpec{{e5, "E_NOT_INVITED"}}, cands: []candExp{v2Cand(unattributed, v2Valid, []string{"charlie"})}}

	// ------------------------------------------------------------------
	// The MVP with a did:warded actor (RFC-0005 §9.5 V9, §11.3)
	// ------------------------------------------------------------------
	add("kel-mvp", "valid",
		"RFC-0005 §9.5 V9, §11.3, §19: the MVP sequence with alice-w (a did:warded) in place of alice: genesis founders alice-w and bob, e1 join(alice-w), e2 join(bob), e3 propose(bob, V2), e4 invite(alice-w, charlie), e5 join(charlie); alice-w's events signed by alice-op-1, her inception in the outer key_events and in V2's embedded bundle. VALID, RESOLVED, V2 ACCEPTED; outer identities alice-w (sequence 0), key_revocation unsupported (the other actors are did:keys), key_basis [].",
		inv("NEG-010", "NEG-012"), nb(mvp, ags(b2), k.inc.env), withNegKeys(s.expect("", mvpOutcome), keyRevocation, r0))

	// All actors did:warded: alice-w and bob-w, AGR-003 among them.
	a3A := g.agr003(v1, "alice-w bob-w")
	a3A.Participants = []agreement.Participant{{Actor: aw, Role: "resource-owner"}, {Actor: bobW, Role: "counterparty"}}
	a3 := a3A.Value()
	v3 := agreement.VersionID(a3)
	both := []idReport{g.report(k.inc, -1), g.report(binc, -1)}
	genW := g.mvpGenesis(v1)
	genW.Nonce = nonce("negotiation alice-w bob-w")
	genW.Founders = []string{aw, bobW}
	sw := g.scenario(genW.Value())
	w1 := sw.join("alice-w", tm(11), nil)
	w2 := sw.join("bob-w", tm(12), nil)
	w3 := sw.propose("bob-w", tm(13), v3, nil, w1, w2)
	b3W := agreement.WithKeyEvents(g.fullBundle(a3), kenvs(k.inc, binc))
	allWarded := outcome{state: stResolved, members: []string{"alice-w", "bob-w"}, heads: []nev{w3},
		cands: []candExp{g.cand(candSpec{v: v3, props: []nev{w3}, participants: []string{"alice-w", "bob-w"}, status: accepted,
			result: rp(withKeys(expValid(v3, "WITHIN_VALIDITY"), "unchecked", both))})}}
	add("kel-all-warded", "valid",
		"RFC-0005 §11.3, RFC-0002 §9.4: founders alice-w and bob-w; e1 join(alice-w), e2 join(bob-w), e3 propose(bob-w, V3), V3 an agreement among alice-w and bob-w with both consents self-signed and both inceptions in its bundle and in the outer key_events. VALID, RESOLVED, V3 ACCEPTED; key_revocation unchecked (every actor of an established event is a did:warded), outer and inner.",
		inv("NEG-010"), pretty(agreement.WithKeyEvents(sw.value([]nev{w1, w2, w3}, ags(b3W)), kenvs(k.inc, binc))),
		withNegKeys(sw.expect("", allWarded), "unchecked", both))

	rR1 := one(g.report(k.r1, -1))
	add("kel-superseded-events", "valid",
		"RFC-0005 V9, RFC-0002 §7.1 KS6: soft rotation 1 of alice-w (alice-op-2) in the outer key_events and in V2's bundle; alice-w's events and consent still signed by alice-op-1. VALID, RESOLVED; outer key_basis [{alice-w, alice-op-1, superseded}], report sequence 1; V2 ACCEPTED, its result with the same basis.",
		inv("NEG-010"), nb(mvp, ags(b2With(k.inc, k.r1)), k.inc.env, k.r1.env),
		withNegKeys(s.expect("", resolved([]nev{e5}, nil, v2Cand(accepted, v2Res(rR1, sup), nil))), keyRevocation, rR1, sup))
	sealE1 := keylog.Seal(negotiation.TagEvent, e1.payload)
	r1hE1 := g.rotate(k.inc, rot{label: "alice-w hard rotation 1 sealing her join", op: "alice-op-2", rots: rots(4, 6),
		compromised: sig("alice-op-1"), seals: sig(sealE1), signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	rHE1 := one(g.report(r1hE1, -1, "alice-op-1"))
	e4op2 := by(e4, "alice-op-2")
	add("kel-fixed-seal-event", "valid",
		fmt.Sprintf("RFC-0002 §5.5, §7.1 KS5, RFC-0005 V9 (fixed seal): the outer key_events hold hard rotation 1 of alice-w declaring alice-op-1 and listing the seal of e1, her join signed by alice-op-1; her invite e4 is signed by alice-op-2. The payload of e1 is %s; its seal, hashref(\"warded/v1/statement-seal\", {\"tag\": \"warded/v1/negotiation-event\", \"payload\": payload}), is %s. VALID, RESOLVED; key_basis [{alice-w, alice-op-1, sealed}]; V2's bundle (her inception only) unchanged.",
			canonical.Encode(e1.payload), sealE1),
		inv("NEG-012"), nb([]nev{e1, e2, e3, e4op2, e5}, ags(b2), k.inc.env, r1hE1.env),
		withNegKeys(s.expect("", mvpOutcome), keyRevocation, rHE1, g.basis("alice-w", "alice-op-1", "sealed")))

	// ------------------------------------------------------------------
	// Unestablished events (RFC-0005 §8, V9, G2)
	// ------------------------------------------------------------------
	e6r := s.reject("bob", tm(16), e3, "", e4)
	add("kel-unestablished-invite", "adversarial",
		"RFC-0005 V9, G1, G2: after the hard rotation of kel-fixed-seal-event (alice-w's join sealed), her invite e4 signed by alice-op-1 and not sealed; e6 reject(bob, e3) with e4 in prev. INDETERMINATE E_KEY_COMPROMISED: e4 is unestablished, neither admitted nor listed in inert; e6 is resolved and admitted; charlie's join citing e4 is resolved and inert E_NOT_INVITED. Members alice-w and bob; V2 UNATTRIBUTED (unadmitted [charlie], rejected_by [bob]); UNDER_DISCUSSION; heads [e5, e6].",
		inv("NEG-012"), nb(append(append([]nev{}, mvp...), e6r), ags(b2), k.inc.env, r1hE1.env),
		withNegKeys(s.expect("E_KEY_COMPROMISED", outcome{state: stDiscussion, members: []string{"alice-w", "bob"}, heads: []nev{e5, e6r},
			inert: []inertSpec{{e5, "E_NOT_INVITED"}}, cands: []candExp{v2Cand(unattributed, v2Valid, []string{"charlie"}, "bob")}}),
			keyRevocation, rHE1, g.basis("alice-w", "alice-op-1", "sealed")))
	add("kel-unestablished-join", "adversarial",
		"RFC-0005 V9, G2: after hard rotation 1 of alice-w declaring alice-op-1 (no seal), her join e1 signed by alice-op-1 and her invite e4 by alice-op-2. INDETERMINATE E_KEY_COMPROMISED: e1 is unestablished, so alice-w is not a member and her invite is inert E_NOT_MEMBER; charlie's join inert E_NOT_INVITED. Members [bob]; V2 UNATTRIBUTED (unadmitted alice-w and charlie); UNDER_DISCUSSION.",
		inv("NEG-012"), nb([]nev{e1, e2, e3, e4op2, e5}, ags(b2), k.inc.env, k.r1h.env),
		withNegKeys(s.expect("E_KEY_COMPROMISED", outcome{state: stDiscussion, members: []string{"bob"}, heads: []nev{e5},
			inert: []inertSpec{{e4op2, "E_NOT_MEMBER"}, {e5, "E_NOT_INVITED"}}, cands: []candExp{v2Cand(unattributed, v2Valid, []string{"alice-w", "charlie"})}}),
			keyRevocation, rH))
	e1op2 := by(e1, "alice-op-2")
	add("kel-unestablished-join-resigned", "valid",
		"RFC-0005 V9, RFC-0002 §5.5: kel-unestablished-join with the join re-signed by alice-op-2 (same payload, same event_id; the same bytes as kel-outer-declaration, kept as a named vector for the rule). VALID, RESOLVED, every event admitted; report compromised [alice-op-1], key_basis [].",
		inv(), nb([]nev{e1op2, e2, e3, e4op2, e5}, ags(b2), k.inc.env, k.r1h.env), withNegKeys(s.expect("", mvpOutcome), keyRevocation, rH))
	e6out := s.join("bob-w", tm(16), nil, e5)
	add("kel-unestablished-outsider", "adversarial",
		"RFC-0005 V9, G2: kel-unestablished-join-resigned (hard rotation 1 of alice-w declaring alice-op-1, her events signed by alice-op-2) plus e6 join(bob-w), a did:warded outsider whose key events are absent, with e5 in prev. INDETERMINATE E_KEL_MISSING: e6 is unestablished, not inert (an established outsider's join would be inert E_NOT_INVITED); RESOLVED, V2 ACCEPTED; heads [e6]; identities alice-w (compromised [alice-op-1]) and bob-w (tip, sequence, terminal and fork null).",
		inv(), nb([]nev{e1op2, e2, e3, e4op2, e5, e6out}, ags(b2), k.inc.env, k.r1h.env),
		withNegKeys(s.expect("E_KEL_MISSING", resolved([]nev{e6out}, nil, v2Cand(accepted, v2Valid, nil))), keyRevocation,
			[]idReport{g.report(k.r1h, -1, "alice-op-1"), noReport(bobW)}))

	// ------------------------------------------------------------------
	// Each V9 code (RFC-0005 V9, RFC-0002 §7.1)
	// ------------------------------------------------------------------
	add("kel-v9-kel-missing", "indeterminate",
		"RFC-0005 V9, KS1: the MVP without outer key_events (the member absent; V2's bundle keeps alice-w's inception). Both events of alice-w are noted E_KEL_MISSING and unestablished. INDETERMINATE E_KEL_MISSING; members [bob]; charlie's join inert E_NOT_INVITED; V2 UNATTRIBUTED (unadmitted alice-w and charlie); UNDER_DISCUSSION.",
		inv("NEG-012"), s.bytes(mvp, ags(b2)), withNegKeys(s.expect("E_KEL_MISSING", unestablished), keyRevocation, one(noReport(aw))))
	e4mal := by(e4, "mallory-op")
	add("kel-v9-key-unknown", "adversarial",
		"RFC-0005 V9, KS3, RFC-0002 §9.5: the MVP with alice-w's invite e4 signed by mallory-op. INDETERMINATE E_KEY_UNKNOWN: e4 is unestablished; members alice-w and bob; charlie's join inert E_NOT_INVITED; V2 UNATTRIBUTED (unadmitted [charlie]).",
		inv("NEG-012"), nb([]nev{e1, e2, e3, e4mal, e5}, ags(b2), k.inc.env), withNegKeys(s.expect("E_KEY_UNKNOWN", inviteNoted), keyRevocation, r0))
	add("kel-v9-key-compromised", "indeterminate",
		"RFC-0005 V9, KS5: hard rotation 1 of alice-w declaring alice-op-1 in the outer key_events; both of her events signed by alice-op-1, unsealed. INDETERMINATE E_KEY_COMPROMISED; members [bob]; V2 UNATTRIBUTED (unadmitted alice-w and charlie).",
		inv("NEG-012"), nb(mvp, ags(b2), k.inc.env, k.r1h.env), withNegKeys(s.expect("E_KEY_COMPROMISED", unestablished), keyRevocation, rH))
	add("kel-v9-kel-duplicity", "indeterminate",
		"RFC-0005 V9, KS4: a fork at sequence 1 of alice-w in the outer key_events (rotation 1 naming alice-op-2, and the rotation 1 naming alice-op-4); both of her events signed by alice-op-2. INDETERMINATE E_KEL_DUPLICITY; members [bob]; V2 UNATTRIBUTED (unadmitted alice-w and charlie).",
		inv("NEG-012"), nb([]nev{e1op2, e2, e3, e4op2, e5}, ags(b2), k.inc.env, k.r1.env, k.r1b.env), withNegKeys(s.expect("E_KEL_DUPLICITY", unestablished), keyRevocation, rFork))

	// ------------------------------------------------------------------
	// Order of notes and permutation twins (RFC-0005 §11.3, §13)
	// ------------------------------------------------------------------
	twin := func(name, category, desc string, events []nev, perm []int, agreements []canonical.Value, kes []canonical.Value, exp negExpected) {
		add(name, category, desc, inv(), nb(events, agreements, kes...), exp)
		add("twin-"+name, category, "Permutation twin of "+name+" (events reordered): the same result.", inv(), nb(permute(events, perm...), agreements, kes...), exp)
	}
	// e4mal has e4's payload, so e1 sorts before it (the genesis nonce,
	// above).
	first, firstName := "E_KEY_COMPROMISED", "e1 (alice-op-1, declared: E_KEY_COMPROMISED)"
	if e4mal.id < e1.id {
		panic("vectorgen: kel-v9-two-codes: e4 sorts before e1")
	}
	twin("kel-v9-two-codes", "adversarial",
		fmt.Sprintf("RFC-0005 V9 (event_id order), §13: hard rotation 1 of alice-w declaring alice-op-1 in the outer key_events; her join e1 signed by alice-op-1 (E_KEY_COMPROMISED) and her invite e4 by mallory-op (E_KEY_UNKNOWN). V9 runs in ascending event_id order, so error is the code of the event with the smaller event_id, here %s, in every order of events. Members [bob]; V2 UNATTRIBUTED.", firstName),
		[]nev{e1, e2, e3, e4mal, e5}, []int{4, 3, 2, 1, 0}, ags(b2), vals(k.inc.env, k.r1h.env),
		withNegKeys(s.expect(first, unestablished), keyRevocation, rH))
	ghost := nev{id: fillerID("kel dangling prev")}
	e6g := s.reject("bob", tm(17), e3, "", ghost)
	twin("kel-v9-before-g1", "adversarial",
		"RFC-0005 §11.3 order of notes: the MVP with alice-w's invite signed by mallory-op (a V9 note) and e6 reject(bob, e3) whose only prev is the event_id of no event (a G1 note, E_EVENT_MISSING). INDETERMINATE E_KEY_UNKNOWN (V9 notes before G1 notes) in every order of events; e6 unresolved.",
		[]nev{e1, e2, e3, e4mal, e5, e6g}, []int{5, 3, 0, 4, 1, 2}, ags(b2), vals(k.inc.env),
		withNegKeys(s.expect("E_KEY_UNKNOWN", inviteNoted), keyRevocation, r0))
	e6x := s.reject("bob", tm(18), e3, "", e5)
	e6x = e6x.withEnv(set(e6x.env, "signature.alg", S("X")))
	twin("kel-v6-before-v9", "adversarial",
		`RFC-0005 §11.3 order of notes: the MVP with alice-w's invite signed by mallory-op (a V9 note) and e6 reject(bob, e3) with alg "X" (a V6 note, unusable). INDETERMINATE E_UNSUPPORTED_ALG (V6 notes before V9 notes) in every order of events.`,
		[]nev{e1, e2, e3, e4mal, e5, e6x}, []int{5, 4, 3, 2, 1, 0}, ags(b2), vals(k.inc.env),
		withNegKeys(s.expect("E_UNSUPPORTED_ALG", inviteNoted), keyRevocation, r0))
	r1X := k.r1.withAlgX()
	twin("kel-k4-before-v9", "adversarial",
		`RFC-0005 §11.3 order of notes: the outer key_events hold alice-w's inception and her rotation 1 with alg "X" (a K4 note; the rotation is unusable); alice-w's invite signed by mallory-op (a V9 note). INDETERMINATE E_UNSUPPORTED_ALG (K4 before V9) in every order of events.`,
		mvpWith(mvp, 3, e4mal), []int{1, 0, 4, 2, 3}, ags(b2), vals(k.inc.env, r1X),
		withNegKeys(s.expect("E_UNSUPPORTED_ALG", inviteNoted), keyRevocation, r0))
	twin("kel-k1-before-k4-v9", "adversarial",
		`RFC-0005 §11.3, RFC-0002 §6.1: kel-k4-before-v9 with an element of the reserved type "warded.key-event.witness" added to the outer key_events after the alg "X" rotation. INDETERMINATE E_UNSUPPORTED_KEY_EVENT (K1 first) in every order of events.`,
		mvpWith(mvp, 3, e4mal), []int{3, 4, 0, 1, 2}, ags(b2), vals(k.inc.env, r1X, g.witness()),
		withNegKeys(s.expect("E_UNSUPPORTED_KEY_EVENT", inviteNoted), keyRevocation, r0))

	// ------------------------------------------------------------------
	// A did:warded invitee (RFC-0005 G2)
	// ------------------------------------------------------------------
	e6i := s.invite("alice-w", tm(16), "bob-w", e3, e5)
	e7j := s.join("bob-w", tm(17), &e6i, e6i)
	add("kel-warded-invitee", "valid",
		"RFC-0005 G2, RFC-0002 §3.3: the MVP plus e6 invite(alice-w, bob-w, e3) and e7 join(bob-w, e6), with bob-w's inception in the outer key_events. Both admitted; bob-w listed in members. VALID, RESOLVED; identities alice-w and bob-w.",
		inv("NEG-012"), nb(append(append([]nev{}, mvp...), e6i, e7j), ags(b2), k.inc.env, binc.env),
		withNegKeys(s.expect("", outcome{state: stResolved, members: []string{"alice-w", "bob", "bob-w", "charlie"}, heads: []nev{e7j},
			cands: []candExp{v2Cand(accepted, v2Valid, nil)}}), keyRevocation, both))

	// ------------------------------------------------------------------
	// Embedded key events are independent (RFC-0005 §7.2, ADR-0009
	// confirmation 9)
	// ------------------------------------------------------------------
	pendingV2 := func(result *expected) outcome {
		return outcome{state: stDiscussion, members: abc, heads: []nev{e5}, cands: []candExp{v2Cand(pending, result, nil)}}
	}
	add("kel-embedded-key-events-missing", "indeterminate",
		"RFC-0005 §7.2, RFC-0004 C9a: the MVP with V2's bundle without key_events; alice-w's inception is only in the outer key_events, which never apply to embedded bundles. Outer VALID; inner INDETERMINATE E_KEL_MISSING (missing [alice-w]); V2 PENDING; UNDER_DISCUSSION.",
		inv("AN-001"), nb(mvp, ags(g.fullBundle(a2)), k.inc.env),
		withNegKeys(s.expect("", pendingV2(rp(withKeys(expIndet("E_KEL_MISSING", v2, []string{aw}), keyRevocation, one(noReport(aw)))))), keyRevocation, r0))
	add("kel-embedded-own-key-events", "valid",
		"RFC-0005 §7.2, §9.8: V2's bundle carries alice-w's inception and soft rotation 1 (her consent signed by alice-op-1: superseded inside), the outer key_events her inception only (her events current outside). VALID, RESOLVED; V2 ACCEPTED, its result equal to the standalone result of that bundle (key_basis superseded, report sequence 1); outer key_basis [], report sequence 0.",
		inv("AN-001"), nb(mvp, ags(b2With(k.inc, k.r1)), k.inc.env),
		withNegKeys(s.expect("", resolved([]nev{e5}, nil, v2Cand(accepted, v2Res(rR1, sup), nil))), keyRevocation, r0))
	add("kel-embedded-declaration", "indeterminate",
		"RFC-0005 §10.2, RFC-0002 §9: hard rotation 1 of alice-w declaring alice-op-1, which signed her consent, added to V2's bundle (the outer key_events keep her inception only). Outer VALID; inner INDETERMINATE E_KEY_COMPROMISED (missing [alice-w]); V2 leaves ACCEPTED: PENDING; UNDER_DISCUSSION.",
		inv("NEG-003"), nb(mvp, ags(b2With(k.inc, k.r1h)), k.inc.env),
		withNegKeys(s.expect("", pendingV2(rp(withKeys(expIndet("E_KEY_COMPROMISED", v2, []string{aw}), keyRevocation, rH)))), keyRevocation, r0))
	add("kel-outer-declaration", "valid",
		"RFC-0005 §7.2, ADR-0009 confirmation 9: the same declaration added only to the outer key_events, alice-w's events signed by alice-op-2, her new op key; V2's bundle unchanged (her inception, her consent by alice-op-1). VALID, RESOLVED; V2 still ACCEPTED with its result unchanged, while the outer identities lists alice-op-1 in compromised.",
		inv("AN-001"), nb([]nev{e1op2, e2, e3, e4op2, e5}, ags(b2), k.inc.env, k.r1h.env), withNegKeys(s.expect("", mvpOutcome), keyRevocation, rH))
	takeover := g.rotate(k.inc, rot{label: "alice-w rotation 1 by mallory", op: "mallory-op", m: 1, rots: sig("mallory-rot-1"),
		signers: sig("mallory-op", "mallory-rot-1")})
	add("kel-outer-unauthorized-rotation", "adversarial",
		"RFC-0005 K1–K9, RFC-0002 K9: the MVP with a rotation 1 chained to alice-w's inception in the outer key_events, naming mallory-op and signed by mallory-op and mallory-rot-1 (keys the inception never committed to). INVALID E_KEL_AUTHORITY.",
		inv("NEG-012"), nb(mvp, ags(b2), k.inc.env, takeover.env), expNegInvalid("E_KEL_AUTHORITY"))

	// ------------------------------------------------------------------
	// Forms and keys (RFC-0005 N1, V1, V5; RFC-0002 §3.3)
	// ------------------------------------------------------------------
	upper := identity.DIDWardedPrefix + strings.ToUpper(aw[len(identity.DIDWardedPrefix):])
	genBad := g.mvpGenesis(v1)
	genBad.Nonce = nonce("negotiation founder w1")
	genBad.Founders = []string{upper, g.did("bob")}
	sBad := g.scenario(genBad.Value())
	add("kel-schema-founder-w1", "invalid",
		"RFC-0005 N1, RFC-0002 §2.2 W1: a genesis whose first founder is alice-w's identifier with uppercase hex digits; e1 join(bob) (E_SCHEMA).",
		inv(), pretty(agreement.WithKeyEvents(sBad.value([]nev{sBad.join("bob", tm(12), nil)}, nil), kenvs(k.inc))), expNegInvalid("E_SCHEMA"))
	badActor := g.signEvent("alice-op-1", set(s.join("alice-w", tm(16), nil, e5).payload, "actor", S(upper)))
	add("kel-schema-actor-w1", "invalid",
		"RFC-0005 V1, W1: the MVP plus an event whose actor is alice-w's identifier with uppercase hex digits, signed by alice-op-1 (E_SCHEMA).",
		inv(), nb(append(append([]nev{}, mvp...), badActor), ags(b2), k.inc.env), expNegInvalid("E_SCHEMA"))
	add("kel-schema-event-signature-key-warded", "invalid",
		"RFC-0005 V1, §6.4: the MVP with alice-w's join whose signature.key is alice-w itself (a did:warded); a signature key is always a did:key (E_SCHEMA).",
		inv(), nb(mvpWith(mvp, 0, e1.withEnv(set(e1.env, "signature.key", S(aw)))), ags(b2), k.inc.env), expNegInvalid("E_SCHEMA"))
	rejected := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	add("kel-key-event-rejected", "invalid",
		fmt.Sprintf("RFC-0005 V5: the MVP with alice-w's join whose signature.key is %s (RFC-0006 §6.5 entry 1), rejected before any key state is computed (E_KEY).", identity.RejectedEncodings[0]),
		inv(), nb(mvpWith(mvp, 0, e1.withEnv(set(e1.env, "signature.key", S(rejected)))), ags(b2), k.inc.env), expNegInvalid("E_KEY"))

	// ------------------------------------------------------------------
	// Halts and limits (RFC-0005 B1, §7.1, §7.3)
	// ------------------------------------------------------------------
	halted := agreement.WithKeyEvents(set(s.value(mvp, ags(b2)), "spec", S("warded/0.9")), kenvs(k.inc))
	add("kel-halt-with-key-events", "indeterminate",
		`RFC-0005 B1, §11.3: kel-mvp with bundle spec "warded/0.9". INDETERMINATE E_UNSUPPORTED_SPEC; key_revocation unsupported, identities and key_basis null.`,
		inv(), pretty(halted), expNegHalt("E_UNSUPPORTED_SPEC", ""))
	long := g.longChain(256)
	add("kel-limit-256-key-events", "valid",
		"RFC-0005 §7.1: the MVP with 256 outer key_events (the maximum): alice-w's inception and 255 rotations, each keeping alice-op-1. VALID, RESOLVED; report sequence 255; key_basis [].",
		inv(), nb(mvp, ags(b2), kenvs(long[:256]...)...), withNegKeys(s.expect("", mvpOutcome), keyRevocation, one(g.report(long[255], -1))))
	add("kel-limit-257-key-events", "invalid",
		"RFC-0005 §7.1, B2: the MVP with 257 outer key_events (E_SCHEMA).",
		inv(), nb(mvp, ags(b2), kenvs(long...)...), expNegInvalid("E_SCHEMA"))
	w := g.wardedAgr("alice-w", "alice-w", "bob").Value()
	wID := agreement.VersionID(w)
	deep := agreement.WithKeyEvents(agreement.Bundle(w, g.signAs(g.payload(w, "alice-w", "resource-owner"), "alice-op-2"), g.consent(w, "bob", "counterparty")), kenvs(k.inc, k.r1))
	e6p := s.propose("alice-w", tm(16), wID, nil, e5)
	add("kel-limit-deepest-embedded-key-events", "valid",
		"RFC-0005 §7.3, §9.8: the MVP plus e6 propose(alice-w, W), where W's bundle is that of agreement/kel-limit-deepest-bundle (depth 6 through key_events: bundle, key_events, envelope, payload, next, digests), embedded at depth 8. VALID, RESOLVED; W ACCEPTED (participants alice-w and bob, both members), its result equal to its standalone result.",
		inv("AN-001"), nb(append(append([]nev{}, mvp...), e6p), ags(b2, deep), k.inc.env),
		withNegKeys(s.expect("", resolved([]nev{e6p}, nil, v2Cand(accepted, v2Valid, nil),
			g.cand(candSpec{v: wID, props: []nev{e6p}, participants: []string{"alice-w", "bob"}, status: accepted,
				result: rp(withKeys(expValid(wID, "WITHIN_VALIDITY"), keyRevocation, rR1))}))), keyRevocation, r0))

	// ------------------------------------------------------------------
	// Unresolved events count for the key members (RFC-0005 §8, V9, G1,
	// §11.3; RFC-0002 §9.4)
	// ------------------------------------------------------------------
	w4 := sw.join("charlie", tm(14), nil, nev{id: fillerID("kel unresolved did:key join")})
	add("kel-unresolved-relied-on", "indeterminate",
		"RFC-0005 §8, G1, §11.3, RFC-0002 §9.4: kel-all-warded plus e4 join(charlie), whose only prev is the event_id of no event. INDETERMINATE E_EVENT_MISSING: e4 is unresolved, but it is usable and its actor is a did:key, so it is established and its actor is relied on: key_revocation unsupported (unchecked in kel-all-warded). RESOLVED, V3 ACCEPTED with its result unchanged (unchecked); heads [e3]; identities alice-w and bob-w.",
		inv("NEG-010"), pretty(agreement.WithKeyEvents(sw.value([]nev{w1, w2, w3, w4}, ags(b3W)), kenvs(k.inc, binc))),
		withNegKeys(sw.expect("E_EVENT_MISSING", allWarded), keyRevocation, both))
	b1 := g.bob1("bob-w rotation 1", "bob-op-2")
	e6u := s.join("bob-w", tm(16), nil, nev{id: fillerID("kel unresolved did:warded join")})
	add("kel-unresolved-judged", "indeterminate",
		"RFC-0005 V9, G1, §11.3: the MVP plus e6 join(bob-w), signed by bob-op-1, whose only prev is the event_id of no event; the outer key_events add bob-w's inception and its soft rotation 1 naming bob-op-2. INDETERMINATE E_EVENT_MISSING: e6 is unresolved, but V9 judged it (ok, superseded), so identities lists bob-w (sequence 1) and key_basis holds [{bob-w, bob-op-1, superseded}]. RESOLVED, V2 ACCEPTED; heads [e5].",
		inv("NEG-010"), nb(append(append([]nev{}, mvp...), e6u), ags(b2), k.inc.env, binc.env, b1.env),
		withNegKeys(s.expect("E_EVENT_MISSING", mvpOutcome), keyRevocation,
			[]idReport{g.report(k.inc, -1), g.report(b1, -1)}, g.basis("bob-w", "bob-op-1", "superseded")))
	return vs
}

// mvpWith returns a copy of events with the element at index i replaced.
func mvpWith(events []nev, i int, e nev) []nev {
	out := append([]nev{}, events...)
	out[i] = e
	return out
}
