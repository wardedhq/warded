// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
)

// The integration vectors of M6 (testvectors/README.md, "Required coverage
// for M6 integration") put what the milestone adds into one run: a conflict
// with a supplied key snapshot and a conflict with a witness checkpoint, in
// the step order of RFC-0004 §8.1 and RFC-0007 §8.1 (X4); results that keep
// their code at every verification time, and results that only the time
// changes (X11); and agreement continuity, checkpoints and key snapshots
// together. Every expected result is written by hand from RFC-0002 §6–§7,
// RFC-0004 §8–§9, RFC-0005 §9–§11 and RFC-0007 §8–§9; only identifiers are
// computed.

// Verification times around the window of a checkpoint issued at wT1 or wT2
// for max_age 86400: at flipLast, wT1 is exactly 86400 seconds old, the last
// second at which it counts; flipAfter is one second later; flipEarly is
// one second before wT2, whose checkpoints are not relevant yet (RFC-0002
// §7.6 KF2, KF4).
const (
	flipLast  = "2026-12-09T11:00:00Z"
	flipAfter = "2026-12-09T11:00:01Z"
	flipEarly = "2026-12-08T11:29:59Z"
)

// freshPair are two checkpoints of the key event tip, by witness-1 at t1 and
// by witness-2 at t2.
func (g *gen) freshPair(tip kev, t1, t2 string) []canonical.Value {
	return []canonical.Value{g.cp(tip, "witness-1", t1), g.cp(tip, "witness-2", t2)}
}

// aliceXRotation1 is the witnessed soft rotation 1 of alice-x, which names
// alice-op-2 and keeps her witnesses.
func (g *gen) aliceXRotation1() kev {
	return g.rotate(g.incs["alice-x"], rot{label: "alice-x rotation 1", op: "alice-op-2", rots: names("alice-rot-", 4, 6), witnesses: g.stdW(),
		signers: []string{"alice-rot-1", "alice-rot-2", "alice-op-2"}})
}

// ----------------------------------------------------------------------
// agreement/
// ----------------------------------------------------------------------

// crossAgreementVectors returns the integration vectors for agreements. The
// conflicts are of two identities of one agreement WX: alice-w
// (resource-owner, not witnessed), whose inception is known only from a
// supplied key snapshot, and bob-x (counterparty, witnessed), whose
// inception is in key_events. Both consents are self-signed by the op keys
// of the inceptions.
func (g *gen) crossAgreementVectors() []agrVector {
	var vs []agrVector
	addAt := func(name, category, at, desc string, bundle canonical.Value, h vecHistory, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, at: at, bundle: pretty(bundle), history: h, exp: exp})
	}
	add := func(name, category, desc string, bundle canonical.Value, h vecHistory, exp expected) {
		addAt(name, category, verifyAt, desc, bundle, h, exp)
	}
	L := func(v ...canonical.Value) []canonical.Value { return v }
	cat := func(lists ...[]canonical.Value) []canonical.Value {
		var out []canonical.Value
		for _, l := range lists {
			out = append(out, l...)
		}
		return out
	}
	aw, ax, bx := g.did("alice-w"), g.did("alice-x"), g.did("bob-x")
	awInc, axInc, bxInc := g.incs["alice-w"], g.incs["alice-x"], g.incs["bob-x"]
	bobR := g.report(bxInc, -1)

	// ------------------------------------------------------------------
	// Two identities, two kinds of conflict (X4)
	// ------------------------------------------------------------------
	wx := g.wardedAgr("alice-w bob-x", "alice-w", "bob-x").Value()
	wxID := agreement.VersionID(wx)
	aliceC, bobC := g.consent(wx, "alice-w", "resource-owner"), g.consent(wx, "bob-x", "counterparty")
	s0 := snapshotOf(awInc)
	bobFresh := g.freshPair(bxInc, wT1, wT2)
	wxb := func(consents, stats, cps []canonical.Value, kes ...kev) canonical.Value {
		b := agreement.Bundle(wx, consents...)
		if stats != nil {
			b = agreement.BundleWith(wx, consents, nil, stats)
		}
		return agreement.WithCheckpoints(agreement.WithKeyEvents(b, kenvs(kes...)), cps)
	}
	add("x-snapshot-and-witnesses", "valid",
		"RFC-0002 §5.12, §7.5, §7.6, §9.4, RFC-0004 C9a, C9b: participants alice-w (not witnessed) and bob-x (witnessed), both consents self-signed. alice-w's inception is known only from the supplied key snapshot; bob-x's is in key_events, and witness_checkpoints names it twice (witness-1 at "+wT1+", witness-2 at "+wT2+"). Each identity is judged by its own rules: VALID; identities reports both at sequence 0; key_revocation unchecked, since alice-w, who is relied on, is not witnessed; key_freshness [{bob-x, fresh, "+wT1+"}]; key_snapshots [the snapshot_id].",
		wxb(L(aliceC, bobC), nil, bobFresh, bxInc), snaps(s0),
		withSnaps(withFresh(withKeys(expValid(wxID, "WITHIN_VALIDITY"), "unchecked", []idReport{g.report(awInc, -1), bobR}), freshE(bx, wT1)), s0))

	// The two conflicts: key_events holds a rotation 1 of alice-w that her
	// summarized inception never authorized, and witness-3 names a key event
	// of bob-x that the run does not have.
	takeover := g.takeover("alice-w")
	unknown := g.cpOf(bx, 1, fillerID("bob-x head beside a snapshot conflict"), "witness-3", wT3)
	conflicts := append(append([]canonical.Value{}, bobFresh...), unknown)
	aliceFirst, bobFirst := L(aliceC, bobC), L(bobC, aliceC)
	// clash is the result of every bundle with both conflicts: neither
	// consent counts, whatever is noted first.
	clash := func(code string) expected {
		e := withKeys(expIndet(code, wxID, []string{aw, bx}), keyRevocation, []idReport{noReport(aw), bobR})
		return withSnaps(withFresh(e, conflictE(bx)), s0)
	}
	add("x-conflicts-snapshot-first", "adversarial",
		"RFC-0004 §8.1, C9a, C9b, RFC-0002 §7.1 KS0, §7.6 KF3 (X4): x-snapshot-and-witnesses with two conflicts, of two identities. key_events also holds a rotation 1 of alice-w signed by mallory-op and mallory-rot-1, keys that her summarized inception never committed to (K9 fails against the record); witness-3's checkpoint of bob-x, at "+wT3+", names at sequence 1 a head that no key event has. The consents run in bundle order: C9a notes alice-w first, then C9b notes bob-x. INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, state PROPOSED, missing [alice-w, bob-x]; both reports are present, alice-w's in the null form; key_freshness [{bob-x, conflict, null}]; key_snapshots [the snapshot_id]; key_revocation unsupported (no consent counted).",
		wxb(aliceFirst, nil, conflicts, takeover, bxInc), snaps(s0), clash("E_KEY_SNAPSHOT_CONFLICT"))
	add("x-conflicts-witness-first", "adversarial",
		"RFC-0004 §8.1, C9b (X4): x-conflicts-snapshot-first with bob-x's consent first in the bundle. C9b notes his conflict before C9a notes hers: INDETERMINATE E_KEY_STATE_CONFLICT; nothing else in the result changes.",
		wxb(bobFirst, nil, conflicts, takeover, bxInc), snaps(s0), clash("E_KEY_STATE_CONFLICT"))
	stranger := authority.SignStatus(authority.Status{Issuer: aw, IssuedAt: stAt}.Value(), g.actors["mallory"].sk)
	add("x-conflicts-status-first", "adversarial",
		"RFC-0004 §8.1, S8, RFC-0002 §7.1 KS0, §7.4 (X4): x-conflicts-witness-first plus a status of alice-w that lists nothing, signed by mallory, whose key is in no key event of hers. S8 notes the snapshot conflict of its issuer before any consent is judged: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT; nothing else in the result changes.",
		wxb(bobFirst, L(stranger), conflicts, takeover, bxInc), snaps(s0), clash("E_KEY_SNAPSHOT_CONFLICT"))
	algX := set(g.cp(bxInc, "witness-3", "2026-12-08T10:45:00Z"), "signature.alg", S("X"))
	withAlg := append(append([]canonical.Value{}, conflicts...), algX)
	add("x-conflicts-checkpoint-alg-first", "adversarial",
		`RFC-0004 §8.1, RFC-0002 CP5 (X4): x-conflicts-status-first plus witness-3's checkpoint of bob-x's inception at 2026-12-08T10:45:00Z with signature.alg "X". CP5 notes it before S8: INDETERMINATE E_UNSUPPORTED_ALG; the element is unusable, and nothing else in the result changes.`,
		wxb(bobFirst, L(stranger), withAlg, takeover, bxInc), snaps(s0), clash("E_UNSUPPORTED_ALG"))
	add("x-conflicts-supplied-event-first", "adversarial",
		"RFC-0004 §8.1, RFC-0002 §6, K1 (X4): the bundle of x-conflicts-checkpoint-alg-first; the verifier also supplies a key event log with one element of the reserved type \"warded.key-event.witness\". K1 notes a supplied element as one of the bundle, after K9 and before the checkpoints: INDETERMINATE E_UNSUPPORTED_KEY_EVENT; nothing else in the result changes.",
		wxb(bobFirst, L(stranger), withAlg, takeover, bxInc), logs(keyLog(reserved())).snaps(s0), clash("E_UNSUPPORTED_KEY_EVENT"))

	// XX: alice-x (resource-owner) and bob-x (counterparty), both
	// witnessed.
	xx := g.wardedAgr("alice-x bob-x", "alice-x", "bob-x").Value()
	xxID := agreement.VersionID(xx)
	xxb := func(cps []canonical.Value, kes ...kev) canonical.Value {
		return agreement.WithCheckpoints(agreement.WithKeyEvents(g.fullBundle(xx), kenvs(kes...)), cps)
	}
	aliceFresh := g.freshPair(axInc, wT1, wT2)
	x0 := snapshotOf(axInc)
	xThreshold := set(x0, "records.0.witnesses.threshold", canonical.Int(1))
	aliceUnknown := g.cpOf(ax, 1, fillerID("alice-x head beside a snapshot conflict"), "witness-3", wT3)
	add("x-conflicts-one-identity", "adversarial",
		"RFC-0002 §6.4 (Witnesses), §7.1 KS0, §7.5, RFC-0004 C9a (X4): participants alice-x and bob-x, both witnessed, with their inceptions and fresh checkpoints. alice-x has both conflicts: the supplied key snapshot gives her inception the witness threshold 1 in place of 2 (KC), and witness-3's checkpoint names at sequence 1 a head that no key event has. KS0 decides, and with nothing established about her no witness is designated: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-x]; her report in the null form; key_freshness has no entry for her, neither conflict nor stale; bob-x's consent counts (key_revocation fresh).",
		xxb(cat(aliceFresh, L(aliceUnknown), bobFresh), axInc, bxInc), snaps(xThreshold),
		withSnaps(withFresh(withKeys(expIndet("E_KEY_SNAPSHOT_CONFLICT", xxID, []string{ax}), "fresh", []idReport{noReport(ax), bobR}), freshE(bx, wT1)), xThreshold))

	// ------------------------------------------------------------------
	// The verification time (X11)
	// ------------------------------------------------------------------
	twice := wxb(aliceFirst, nil, append(append([]canonical.Value{}, conflicts...), bobFresh[0]), takeover, bxInc)
	add("x-invalid-duplicate-checkpoint", "invalid",
		"RFC-0004 §8.1, §9.1, RFC-0002 CP3 (X11): x-conflicts-snapshot-first with witness-1's checkpoint of bob-x a second time. CP3 fails before any key state is judged: INVALID E_DUPLICATE_CHECKPOINT, not one of the two conflicts.",
		twice, snaps(s0), expInvalid("E_DUPLICATE_CHECKPOINT"))
	addAt("x-invalid-duplicate-checkpoint-later", "invalid", atFar,
		"RFC-0004 §9.1 (X11): x-invalid-duplicate-checkpoint verified at "+atFar+", when no checkpoint is in any window. INVALID and its code depend on the bundle bytes and the supplied key history only: the same result.",
		twice, snaps(s0), expInvalid("E_DUPLICATE_CHECKPOINT"))
	joint := xxb(cat(aliceFresh, bobFresh), axInc, bxInc)
	jointH := logs(keyLog(g.takeover("alice-x").env))
	add("x-invalid-joint-authority", "invalid",
		"RFC-0002 §6.3, §5.12 (E1, F), RFC-0004 §9.1 (X11): the bundle of witness-fresh, VALID on its own; the supplied log holds only a rotation 1 of alice-x signed by mallory-op and mallory-rot-1, keys that her inception never committed to. Alone it is dangling, which H6 allows; with the inception of the bundle it fails K9: INVALID E_KEL_AUTHORITY, however fresh the checkpoints are.",
		joint, jointH, expInvalid("E_KEL_AUTHORITY"))
	addAt("x-invalid-joint-authority-later", "invalid", atFar,
		"RFC-0004 §9.1 (X11): x-invalid-joint-authority verified at "+atFar+", when alice-x and bob-x are stale. A key event that fails with the supplied key history fails at every verification time: the same result.",
		joint, jointH, expInvalid("E_KEL_AUTHORITY"))

	// One bundle and one key history at three times: only the time changes.
	xr1 := g.aliceXRotation1()
	flip := xxb(cat(g.freshPair(xr1, wT1, wT2), g.freshPair(bxInc, wT3, wT3), g.freshPair(bxInc, wT2, wT2)), bxInc)
	flipH := logs(keyLog(xr1.env)).snaps(x0)
	flipIDs := []idReport{g.report(xr1, -1), bobR}
	sup := g.basis("alice-x", "alice-op-1", "superseded")
	stale := withKeys(expIndet("E_KEY_STATE_STALE", xxID, []string{ax}), "fresh", flipIDs, sup)
	addAt("x-flip-fresh", "valid", flipLast,
		"RFC-0002 §7.6 KF4, §5.12, §6.4 (X11): participants alice-x and bob-x, both witnessed. The supplied key snapshot summarizes alice-x's inception and the supplied log holds her witnessed rotation 1; the bundle has neither. witness_checkpoints names that rotation (witness-1 at "+wT1+", witness-2 at "+wT2+") and, in key_events, bob-x's inception (witness-1 and witness-2, each at "+wT3+" and at "+wT2+"). Verified at "+flipLast+", exactly max_age (86400 s) after "+wT1+": VALID; key_revocation fresh; key_freshness alice-x fresh at "+wT1+", bob-x fresh at "+wT2+"; key_basis [{alice-x, alice-op-1, superseded}]; key_snapshots [the snapshot_id].",
		flip, flipH, withSnaps(withFresh(withKeys(expValid(xxID, "WITHIN_VALIDITY"), "fresh", flipIDs, sup), freshE(ax, wT1), freshE(bx, wT2)), x0))
	addAt("x-flip-stale", "indeterminate", flipAfter,
		"RFC-0002 §7.6 KF4, RFC-0004 C9b (X11): x-flip-fresh verified one second later. witness-1's checkpoint of alice-x leaves the window and one witness is below her threshold: INDETERMINATE E_KEY_STATE_STALE, missing [alice-x]; key_revocation fresh (bob-x, whose consent counts, is fresh at "+wT2+"); identities, key_basis and key_snapshots do not change.",
		flip, flipH, withSnaps(withFresh(stale, staleE(ax), freshE(bx, wT2)), x0))
	addAt("x-flip-stale-before", "indeterminate", flipEarly,
		"RFC-0002 §7.6 KF2, RFC-0004 C9b (X11): x-flip-fresh verified at "+flipEarly+", one second before witness-2's checkpoint of alice-x was issued. A checkpoint dated after the verification time is not relevant: INDETERMINATE E_KEY_STATE_STALE, missing [alice-x]; bob-x is fresh at "+wT3+", by his earlier checkpoints.",
		flip, flipH, withSnaps(withFresh(stale, staleE(ax), freshE(bx, wT3)), x0))

	// ------------------------------------------------------------------
	// Continuity, witnesses and key snapshots in one run
	// ------------------------------------------------------------------
	c := g.witnessedF3()
	sa, sb := snapshotOf(awInc, c.aliceR1), snapshotOf(g.incs["bob-w"], c.bobR1)
	vs = append(vs, agrVector{name: "cont-carry-forward-f3-snapshots", category: "valid", at: verifyAt, fixture: fixtureRef("F3"),
		desc:    "RFC-0004 §4.1, C9b, RFC-0002 §5.10, §5.12, §7.5: the agreement, the consents and the checkpoints of cont-carry-forward-f3-witnessed, a warded/0.8 version 2 of the warded/0.7 fixture F3, without key_events. The key events of alice-w and bob-w (F3's inceptions and the witnessed rotation 1 of each) are known only from two supplied key snapshots, one per identity, whose records also carry the witnesses. VALID with the result of cont-carry-forward-f3-witnessed: agreement_id = vid(F3), key_revocation fresh, key_freshness both fresh at " + wT1 + "; key_snapshots [the two snapshot_ids].",
		bundle:  pretty(agreement.WithCheckpoints(versionBundle(c.v2, []canonical.Value{g.fx.F3.value}, c.consents...), c.cps)),
		history: snaps(sa, sb), exp: withSnaps(c.valid, sa, sb)})
	return vs
}

// ----------------------------------------------------------------------
// negotiation/
// ----------------------------------------------------------------------

// crossNegotiationVectors returns the integration vectors for negotiations:
// two founders join and the second, bob-x, proposes a version 1 between
// them whose origin is AGR-001. Their events are signed by the op keys of
// their inceptions.
func (g *gen) crossNegotiationVectors() []negVector {
	var vs []negVector
	L := func(v ...canonical.Value) []canonical.Value { return v }
	aw, ax, bx := g.did("alice-w"), g.did("alice-x"), g.did("bob-x")
	awInc, axInc, bxInc := g.incs["alice-w"], g.incs["alice-x"], g.incs["bob-x"]
	bobR := g.report(bxInc, -1)
	v1 := agreement.VersionID(g.agr001().Value())
	// between is the record of owner and bob-x, with the version it
	// proposes in e3.
	between := func(owner, label string) (s *negScenario, events []nev, v canonical.Value) {
		a := g.agr003(v1, label)
		a.Participants = []agreement.Participant{{Actor: g.did(owner), Role: "resource-owner"}, {Actor: bx, Role: "counterparty"}}
		v = a.Value()
		gen := g.mvpGenesis(v1)
		gen.Nonce = nonce("negotiation " + label)
		gen.Founders = []string{g.did(owner), bx}
		s = g.scenario(gen.Value())
		e1 := s.join(owner, tm(11), nil)
		e2 := s.join("bob-x", tm(12), nil)
		return s, []nev{e1, e2, s.propose("bob-x", tm(13), agreement.VersionID(v), nil, e1, e2)}, v
	}

	// X4: the outer record and the embedded bundle each meet the conflicts
	// in their own order.
	s, events, v := between("alice-w", "alice-w bob-x cross")
	vid, e3 := agreement.VersionID(v), events[2]
	s0, takeover := snapshotOf(awInc), g.takeover("alice-w")
	ids := []idReport{noReport(aw), bobR}
	embedded := agreement.WithKeyEvents(agreement.Bundle(v, g.consent(v, "bob-x", "counterparty"), g.consent(v, "alice-w", "resource-owner")), kenvs(takeover, bxInc))
	embedded = agreement.WithCheckpoints(embedded, append(g.freshPair(bxInc, wT1, wT2),
		g.cpOf(bx, 1, fillerID("bob-x head beside a snapshot conflict"), "witness-3", wT3)))
	inner := withSnaps(withFresh(withKeys(expIndet("E_KEY_STATE_CONFLICT", vid, []string{aw, bx}), keyRevocation, ids), conflictE(bx)), s0)
	c := g.cand(candSpec{v: vid, props: []nev{e3}, participants: []string{"alice-w", "bob-x"}, unadmitted: []string{"alice-w"}, status: pending, result: rp(inner)})
	vs = append(vs, negVector{name: "x-negotiation-conflicts", category: "adversarial", at: verifyAt,
		desc:    "RFC-0005 §9.5 V9, §9.8 O4, §11.3, RFC-0002 §7.1 KS0, §7.6 KF3 (X4): founders alice-w (not witnessed) and bob-x (witnessed) join, and bob-x proposes a version between them. The outer key_events and the embedded bundle each hold a rotation 1 of alice-w that fails K9 against her inception, known only from the supplied key snapshot, and bob-x's inception; the embedded bundle holds bob-x's consent first, his fresh checkpoints (witness-1, witness-2) and witness-3's checkpoint of him, which names a head that no key event has. The outer record reads no checkpoints: V9 notes alice-w's join, INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, UNDER_DISCUSSION, members [bob-x], key_revocation unchecked. The embedded run notes bob-x first: its result is INDETERMINATE E_KEY_STATE_CONFLICT, missing [alice-w, bob-x], and the candidate is PENDING with alice-w unadmitted. key_snapshots [the snapshot_id] in both results.",
		bundle:  pretty(agreement.WithKeyEvents(s.value(events, L(embedded)), kenvs(takeover, bxInc))),
		history: snaps(s0),
		exp: withNegSnaps(withNegKeys(s.expect("E_KEY_SNAPSHOT_CONFLICT", outcome{state: stDiscussion, members: []string{"bob-x"}, heads: []nev{e3},
			cands: []candExp{c}}), "unchecked", ids), s0)})

	// X11: one record and one key history at two times.
	s, events, v = between("alice-x", "alice-x bob-x cross")
	vid, e3 = agreement.VersionID(v), events[2]
	x0 := snapshotOf(axInc)
	ids = []idReport{g.report(axInc, -1), bobR}
	ab := []string{"alice-x", "bob-x"}
	embedded = agreement.WithKeyEvents(g.fullBundle(v), kenvs(bxInc))
	embedded = agreement.WithCheckpoints(embedded, append(g.freshPair(axInc, wT1, wT2), g.freshPair(bxInc, wT2, wT2)...))
	flip := pretty(agreement.WithKeyEvents(s.value(events, L(embedded)), kenvs(bxInc)))
	at := func(name, category, at, desc, state, status string, inner expected) {
		c := g.cand(candSpec{v: vid, props: []nev{e3}, participants: ab, status: status, result: rp(withSnaps(inner, x0))})
		vs = append(vs, negVector{name: name, category: category, at: at, desc: desc, bundle: flip, history: snaps(x0),
			exp: withNegSnaps(withNegKeys(s.expect("", outcome{state: state, members: ab, heads: []nev{e3}, cands: []candExp{c}}), "unchecked", ids), x0)})
	}
	at("x-negotiation-flip-fresh", "valid", flipLast,
		"RFC-0005 §9.1, §9.8 O4, RFC-0002 §7.6 KF4 (X11): founders alice-x and bob-x (both witnessed) join and bob-x proposes a version between them; alice-x's inception is known only from the supplied key snapshot, which applies to the outer record and to the embedded run. The embedded bundle holds both self-signed consents, bob-x's inception and checkpoints of both inceptions (alice-x: witness-1 at "+wT1+", witness-2 at "+wT2+"; bob-x: both at "+wT2+"). Verified at "+flipLast+", exactly max_age after "+wT1+": VALID, RESOLVED, the candidate ACCEPTED, its key_revocation fresh; the outer key_revocation is unchecked.",
		stResolved, accepted, withFresh(withKeys(expValid(vid, "WITHIN_VALIDITY"), "fresh", ids), freshE(ax, wT1), freshE(bx, wT2)))
	at("x-negotiation-flip-stale", "valid", flipAfter,
		"RFC-0005 §9.1, §9.8 O4, RFC-0004 C9b (X11): x-negotiation-flip-fresh verified one second later. alice-x is stale in the embedded run: its result is INDETERMINATE E_KEY_STATE_STALE, missing [alice-x], and the candidate is PENDING, the negotiation UNDER_DISCUSSION. Members, heads, identities and the verdict of the outer record depend on no time: VALID.",
		stDiscussion, pending, withFresh(withKeys(expIndet("E_KEY_STATE_STALE", vid, []string{ax}), "fresh", ids), staleE(ax), freshE(bx, wT2)))
	return vs
}

// ----------------------------------------------------------------------
// request/
// ----------------------------------------------------------------------

// crosses adds the integration vectors for requests: the root of
// witness-owner, issued by alice-x (witnessed) to agent-a and signed by
// alice-op-1, with her status; then the checkpoint steps CP1, CP2, CP4 and
// CP6 of RFC-0007 §10 that no other request vector reaches.
func (r *reqBuilder) crosses() {
	g := r.g
	L := func(v ...canonical.Value) []canonical.Value { return v }
	addAt := func(name, category, at, desc string, bundle []byte, h vecHistory, exp reqExpected) {
		r.addAt(name, category, at, desc, nil, bundle, exp)
		r.vs[len(r.vs)-1].history = h
	}
	add := func(name, category, desc string, bundle []byte, h vecHistory, exp reqExpected) {
		addAt(name, category, rqAt, desc, bundle, h, exp)
	}
	ax, bw := g.did("alice-x"), g.did("bob-w")
	axInc := g.incs["alice-x"]
	r0 := []idReport{g.report(axInc, -1)}
	x0, sBob := snapshotOf(axInc), snapshotOf(g.incs["bob-w"])
	takeover := g.takeover("bob-w")
	t1, t2 := "2026-12-10T08:00:00Z", "2026-12-10T08:30:00Z"
	fresh := g.freshPair(axInc, t1, t2)
	unknown := g.cpOf(ax, 1, fillerID("alice-x request head"), "witness-2", t2)
	l := g.link(g.rdel("alice-x", "agent-a", "alice-x owner"))
	q := r.leafReq(l.id)
	s := r.with(q)
	s.dels, s.stats = L(l.env), L(g.status("alice-x", rqNB, []string{l.id}, nil))
	owned := reqOf(q.Value(), argsVerified).owned(ax, resR1, resR2)
	counted := owned.counted("fresh", []string{l.id}, times(rqNB))

	// X4.
	c := s
	c.stats = L(s.stats[0], authority.SignStatus(authority.Status{Issuer: bw, IssuedAt: rqNB}.Value(), g.actors["mallory"].sk))
	c.kes, c.cps = kenvs(axInc, takeover), L(fresh[0], unknown)
	add("x-request-conflicts", "adversarial",
		"RFC-0007 §8.1, QT2, RFC-0004 S8, RFC-0002 §7.1 KS0, §7.6 KF3 (X4): witness-owner-conflict (the root of alice-x, whose inception is in key_events and for whom witness-2 names a head that no key event has) plus a status of bob-w signed by mallory; key_events also holds a rotation 1 of bob-w that fails K9 against his inception, known only from the supplied key snapshot. S8 runs before QT: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, then QT2 notes the conflict of alice-x: owner alice-x, authority null, key_revocation unsupported. Both reports are present, bob-w's in the null form; key_freshness [{alice-x, conflict, null}]; key_snapshots [the snapshot_id].",
		c.bytes(), snaps(sBob),
		owned.indet("E_KEY_SNAPSHOT_CONFLICT").keys(keyRevocation, append([]idReport{noReport(bw)}, r0...)).fresh(conflictE(ax)).snaps(sBob))
	vb := g.rqAgr("V alice-x bob-w", "alice-x", "bob-w", "", "").Value()
	vid := agreement.VersionID(vb)
	bd := g.rdel("alice-x", "agent-a", "alice-x owner bound bob-w")
	bd.Agreements, bd.Counterparties = []string{vid}, []string{bw}
	bl := g.link(bd)
	bq := r.req(func(q *request.Request) { q.Authority = bl.id; q.Agreement = vid })
	b := r.with(bq)
	b.dels, b.stats, b.kes, b.cps = L(bl.env), L(g.status("alice-x", rqNB, []string{bl.id}, nil)), kenvs(axInc), fresh
	b.agr = vp(agreement.WithCheckpoints(agreement.WithKeyEvents(g.fullBundle(vb), kenvs(axInc, takeover)), L(fresh[0], unknown)))
	add("x-request-bound-conflicts", "adversarial",
		"RFC-0007 §5.1, §8.7 QA step 6, §9.2, RFC-0004 C9a, C9b (X4): the root of alice-x names a version between alice-x and bob-w, and the request binds to it. The request bundle is clean: her inception and its checkpoints (witness-1 at "+t1+", witness-2 at "+t2+"). The embedded bundle holds her inception, witness-1's checkpoint, witness-2's checkpoint of a head that no key event has, and a rotation 1 of bob-w that fails K9 against his inception, known only from the supplied key snapshot: its run notes alice-x at C9b, then bob-w at C9a, INDETERMINATE E_KEY_STATE_CONFLICT. INDETERMINATE E_AGREEMENT_UNCONFIRMED; the chain is counted (key_revocation fresh, alice-x fresh at "+t1+"); key_snapshots [], since the run of the request judges no identity that the key snapshot summarizes; agreement.key_snapshots [the snapshot_id].",
		b.bytes(), snaps(sBob),
		reqOf(bq.Value(), argsVerified).owned(ax, resR1, resR2).counted("fresh", []string{bl.id}, times(rqNB)).keys("fresh", r0).fresh(freshE(ax, t1)).snaps().
			indet("E_AGREEMENT_UNCONFIRMED").bound(summary("INDETERMINATE", "E_KEY_STATE_CONFLICT", vid, "").snaps(sBob)))

	// X11.
	edge := "2026-12-09T09:03:00Z" // 86400 s before rqAt
	f := s
	f.cps = g.freshPair(axInc, edge, t2)
	add("x-request-flip-fresh", "valid",
		"RFC-0007 §8.8 QT2, RFC-0002 §7.6 KF4 (X11): the root of alice-x, whose inception is known only from the supplied key snapshot; witness-1's checkpoint of it was issued at "+edge+", exactly max_age (86400 s) before the verification time, witness-2's at "+t2+". VALID; key_revocation fresh; key_freshness [{alice-x, fresh, "+edge+"}]; key_snapshots [the snapshot_id].",
		f.bytes(), snaps(x0), counted.keys("fresh", r0).fresh(freshE(ax, edge)).snaps(x0))
	addAt("x-request-flip-stale", "indeterminate", t10("09:03:01"),
		"RFC-0007 §8.8 QT2 (X11): x-request-flip-fresh verified one second later, within the lifetime of the request. witness-1's checkpoint leaves the window: INDETERMINATE E_KEY_STATE_STALE; owner alice-x, authority null, key_revocation unsupported; key_freshness [{alice-x, stale, null}].",
		f.bytes(), snaps(x0), owned.indet("E_KEY_STATE_STALE").keys(keyRevocation, r0).fresh(staleE(ax)).snaps(x0))
	d := s
	d.kes, d.cps = kenvs(axInc), append(append([]canonical.Value{}, fresh...), fresh[0])
	add("x-request-duplicate-checkpoint", "invalid",
		"RFC-0007 §8.5 CP steps (RFC-0002 CP3), §9.1 (X11): witness-owner with witness-1's checkpoint a second time: INVALID E_DUPLICATE_CHECKPOINT.",
		d.bytes(), vecHistory{}, expReqInvalid("E_DUPLICATE_CHECKPOINT"))
	addAt("x-request-duplicate-checkpoint-later", "invalid", atFar,
		"RFC-0007 §9.1 (X11): x-request-duplicate-checkpoint verified at "+atFar+", when the request, the root and every checkpoint are out of their windows. INVALID and its code do not depend on the verification time: the same result.",
		d.bytes(), vecHistory{}, expReqInvalid("E_DUPLICATE_CHECKPOINT"))

	// The other checkpoint steps of RFC-0007 §10.
	third := g.cp(axInc, "witness-3", "2026-12-10T08:45:00Z")
	rejected := S(identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0])))
	for _, v := range []struct {
		name, code, step, desc string
		bad                    canonical.Value
	}{
		{"witness-request-cp-schema", "E_SCHEMA", "CP1", "with a seventh payload member", set(third, "payload.extra", S("x"))},
		{"witness-request-cp-key", "E_KEY", "CP2", "whose witness and signature.key are the did:key of a rejected encoding (RFC-0006 §6.5 entry 1)",
			set(set(third, "payload.witness", rejected), "signature.key", rejected)},
		{"witness-request-cp-signer-mismatch", "E_SIGNER_MISMATCH", "CP4", "signed by witness-1", keylog.SignCheckpoint(cpPayload(third), g.actors["witness-1"].sk)},
		{"witness-request-cp-signature-encoding", "E_SIGNATURE_ENCODING", "CP6", "whose signature value decodes to 63 bytes",
			set(third, "signature.value", S(badEncoding))},
	} {
		w := s
		w.kes, w.cps = kenvs(axInc), append(append([]canonical.Value{}, fresh...), v.bad)
		add(v.name, "invalid", "RFC-0007 §8.5 CP steps (RFC-0002 "+v.step+"), §10: witness-owner plus witness-3's checkpoint of the inception at 2026-12-10T08:45:00Z "+v.desc+": INVALID "+v.code+".",
			w.bytes(), vecHistory{}, expReqInvalid(v.code))
	}
}
