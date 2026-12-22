// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"fmt"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// The vectors of this file were added when the whole of warded/0.8 was
// reviewed. They show rules that no vector showed, or that one case showed
// where a verifier can go wrong in another: the two verifiers already agreed
// on all of them. They belong to the coverage lists of the milestones
// (testvectors/README.md) and are appended, so that no vector is renumbered.
// Every expected result is written by hand from RFC-0002 §5–§7, RFC-0004
// §8–§9, RFC-0005 §9–§10 and RFC-0007 §8; only identifiers are computed. The
// key event and snapshot vectors of the review are at the end of
// witnessKeyVectors and of makeSnapshotVectors.

// adoptionFork returns three rotations of alice-w, whose inception is plain:
// adoption, the witnessed rotation 1 that adopts the witnesses of stdW;
// declared, a witnessed rotation 2 after it that declares alice-op-1
// compromised; and fork, a second rotation 1, which names mallory-op and is
// signed by alice-rot-1 and alice-rot-2, the rotation keys that the
// inception committed to and that the adoption revealed (RFC-0002 §9.3, A
// fork from a state without witnesses).
func (g *gen) adoptionFork() (adoption, declared, fork kev) {
	inc := g.incs["alice-w"]
	adoption = g.rotate(inc, rot{label: "alice-w witnessed rotation 1", op: "alice-op-2", rots: names("alice-rot-", 4, 6), witnesses: g.stdW(),
		signers: []string{"alice-rot-1", "alice-rot-2", "alice-op-2"}})
	declared = g.rotate(adoption, rot{label: "alice-w witnessed hard rotation 2", op: "alice-op-3", rots: names("alice-rot-", 7, 9),
		compromised: []string{"alice-op-1"}, witnesses: g.stdW(), signers: []string{"alice-rot-4", "alice-rot-5", "alice-op-3"}})
	fork = g.rotate(inc, rot{label: "alice-w rotation 1 beside the adoption", op: "mallory-op", m: 1, rots: []string{"mallory-rot-1"},
		signers: []string{"alice-rot-1", "alice-rot-2", "mallory-op"}})
	return adoption, declared, fork
}

// reviewAgreementVectors returns the agreement vectors of the review.
func (g *gen) reviewAgreementVectors() []agrVector {
	var vs []agrVector
	add := func(name, category, desc string, bundle canonical.Value, h vecHistory, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, at: verifyAt, bundle: pretty(bundle), history: h, exp: exp})
	}
	L := func(v ...canonical.Value) []canonical.Value { return v }
	one := func(r idReport) []idReport { return []idReport{r} }
	sig := func(ks ...string) []string { return ks }
	rots := func(from, to int) []string { return names("alice-rot-", from, to) }
	none := vecHistory{}
	aw, ax, bx := g.did("alice-w"), g.did("alice-x"), g.did("bob-x")
	k, sw := g.alice(), g.stdW()
	bwInc, axInc, bxInc := g.incs["bob-w"], g.incs["alice-x"], g.incs["bob-x"]

	// ------------------------------------------------------------------
	// A fork from a state without witnesses (RFC-0002 §6.4
	// Witnesses(X), §7.6, §9.3; ADR-0012, clarification 9)
	// ------------------------------------------------------------------
	// WW: alice-w (resource-owner) and bob-w (counterparty); both consents
	// are self-signed by the op keys of the inceptions, which are plain.
	ww := g.wardedAgr("alice-w bob-w", "alice-w", "bob-w").Value()
	wwID := agreement.VersionID(ww)
	wwb := func(kes ...kev) canonical.Value {
		return agreement.WithKeyEvents(g.fullBundle(ww), kenvs(append(append([]kev{}, kes...), bwInc)...))
	}
	adoption, declared, fork := g.adoptionFork()
	superseded, bobR := g.basis("alice-w", "alice-op-1", "superseded"), g.report(bwInc, -1)
	forked := withFresh(withKeys(expValid(wwID, "WITHIN_VALIDITY"), "unchecked", []idReport{g.report(k.inc, 1), bobR}, superseded))
	add("witness-adoption-presented", "indeterminate",
		"RFC-0002 §5.10, §7.6 KF1, KF4, RFC-0004 C9b: witness-adoption-withheld with the witnessed rotation 1 of alice-w in key_events, still without checkpoints. Her tip designates witnesses, and none vouches: INDETERMINATE E_KEY_STATE_STALE, missing [alice-w]; report sequence 1; key_basis [{alice-w, alice-op-1, superseded}] (C9a judged her key before C9b); key_revocation unchecked (bob-w's consent counted); key_freshness [{alice-w, stale, null}].",
		wwb(k.inc, adoption), none,
		withFresh(withKeys(expIndet("E_KEY_STATE_STALE", wwID, []string{aw}), "unchecked", []idReport{g.report(adoption, -1), bobR}, superseded), staleE(aw)))
	add("witness-adoption-forked", "adversarial",
		"ADR-0012 (R4, clarification 9), RFC-0002 §6.4 Witnesses(X), §7.6 (Forks), §9.3: witness-adoption-presented with one more key event, another rotation 1 of alice-w (mallory-op) signed by alice-rot-1 and alice-rot-2, the rotation keys that the inception committed to and the adoption revealed. Tip(alice-w) is the last event before the fork, the plain inception: she is unwitnessed although the adoption is presented, and alice-op-1, introduced before the fork, counts. VALID; report fork 1, tip the inception; key_basis [{alice-w, alice-op-1, superseded}]; key_revocation unchecked, never fresh; key_freshness [].",
		wwb(k.inc, adoption, fork), none, forked)
	add("kel-history-log-adoption-forked", "adversarial",
		"ADR-0012 (R4, clarification 9), ADR-0013 (clarification 24), RFC-0002 §7.6 (Forks), §9.3: key_events holds alice-w's plain inception and the other rotation 1 of witness-adoption-forked, but not the adoption; the verifier holds the adoption and supplies it in a log. A supplied history is a floor against events that are left out, not against a fork that is added: the result of witness-adoption-forked. VALID; report fork 1; key_revocation unchecked; key_freshness [].",
		wwb(k.inc, fork), logs(keyLog(k.inc.env, adoption.env)), forked)
	sAdopt := snapshotOf(k.inc, adoption)
	add("kel-history-snapshot-adoption-forked", "adversarial",
		"ADR-0012 (R4, clarification 9), RFC-0002 §5.12, §6.4 (Fork), §7.6 (Forks): kel-history-log-adoption-forked with the key snapshot of the inception and the adoption in place of the log. The rotation of the bundle forks from record 0, below the anchor, and the witnesses of record 1 are not those in effect before the fork: VALID; report fork 1; key_revocation unchecked; key_freshness []; key_snapshots [the snapshot_id].",
		wwb(k.inc, fork), snaps(sAdopt), withSnaps(forked, sAdopt))
	add("kel-history-log-adoption-forked-declared", "indeterminate",
		"RFC-0002 §6.4 Compromised(X), §7.1 KS5, §9.3, §11 HO-2: kel-history-log-adoption-forked where the supplied log also holds a rotation 2 of alice-w, after the adoption, that declares alice-op-1 compromised. Declarations count on every branch, so the fork does not hide this one: INDETERMINATE E_KEY_COMPROMISED, missing [alice-w]; report fork 1, compromised [alice-op-1]; key_revocation unchecked (bob-w); key_freshness [].",
		wwb(k.inc, fork), logs(keyLog(k.inc.env, adoption.env, declared.env)),
		withFresh(withKeys(expIndet("E_KEY_COMPROMISED", wwID, []string{aw}), "unchecked", []idReport{g.report(k.inc, 1, "alice-op-1"), bobR})))

	// ------------------------------------------------------------------
	// A revocation by the successor of the key that signed the link, while
	// its issuer is not fresh (RFC-0002 §7.4, §7.6; RFC-0003 C14)
	// ------------------------------------------------------------------
	// XA: alice-x (resource-owner), who consents through agent-a, and bob.
	xa := g.wardedAgr("alice-x", "alice-x", "bob").Value()
	xaID := agreement.VersionID(xa)
	xr1 := g.aliceXRotation1()
	dL := g.link(g.dbase("alice-x", "agent-a", "alice-x root")) // signed by alice-op-1
	successor := authority.SignStatus(authority.Status{Issuer: ax, IssuedAt: stAt, Revoked: []string{dL.id}}.Value(), g.actors["alice-op-2"].sk)
	revoked := agreement.WithKeyEvents(agreement.BundleWith(xa, L(g.dconsent(xa, "alice-x", "resource-owner", "agent-a", dL.id), g.consent(xa, "bob", "counterparty")),
		L(dL.env), L(successor)), kenvs(axInc, xr1))
	add("witness-revoking-status-successor-stale", "invalid",
		"RFC-0003 C14 before C15, RFC-0002 §7.4, §7.6 (KeyFresh is never called for a status): alice-x's root to agent-a is signed by alice-op-1; her witnessed rotation 1 names alice-op-2, which signs her status that lists the root in revoked; no checkpoints, so she is stale. The status is judged ok by KeyState alone and revokes in full, not only what alice-op-2 itself signed: INVALID E_REVOKED.",
		revoked, none, expInvalid("E_REVOKED"))
	add("witness-revoking-status-successor-conflict", "invalid",
		"RFC-0003 C14 before C15, RFC-0002 §7.4, §7.6: witness-revoking-status-successor-stale with checkpoints of rotation 1 (witness-1 at "+wT1+", witness-2 at "+wT2+") and witness-3's checkpoint at "+wT3+" naming at sequence 2 a head that no key event has, so that alice-x conflicts. INVALID E_REVOKED.",
		agreement.WithCheckpoints(revoked, append(g.freshPair(xr1, wT1, wT2), g.cpOf(ax, 2, fillerID("alice-x head above rotation 1"), "witness-3", wT3))),
		none, expInvalid("E_REVOKED"))

	// ------------------------------------------------------------------
	// K9 against records alone: the clauses that no vector of an anchored
	// rotation reached (RFC-0002 §6.3)
	// ------------------------------------------------------------------
	// W: alice-w (resource-owner) and bob; both consents are self-signed,
	// alice-w's by alice-op-1.
	w := g.wardedAgr("alice-w", "alice-w", "bob").Value()
	wID := agreement.VersionID(w)
	wb := func(kes ...kev) canonical.Value { return agreement.WithKeyEvents(g.fullBundle(w), kenvs(kes...)) }
	conflictA := func(s canonical.Value) expected {
		return withSnaps(withKeys(expIndet("E_KEY_SNAPSHOT_CONFLICT", wID, []string{aw}), keyRevocation, one(noReport(aw))), s)
	}
	// k9 adds a vector whose key_events holds the rotation r alone, and
	// whose supplied key snapshot summarizes the ancestors of r.
	k9 := func(name, desc string, r kev, summarized ...kev) {
		s := snapshotOf(summarized...)
		exp := conflictA(s)
		if r.ev.Witnesses != nil {
			exp = withFresh(exp)
		}
		add(name, "adversarial",
			"RFC-0002 §6.3 K9 (anchored rotations), §7.1 KS0: "+desc+" The rotation is chained to a record: a conflict, not a failure. INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]; her report in the null form; key_snapshots lists the snapshot.",
			wb(r), snaps(s), exp)
	}
	k9("kel-history-snapshot-k9-threshold",
		"the supplied key snapshot summarizes alice-w's inception; key_events holds her rotation 1 signed by alice-rot-1 and alice-op-2 only. Clause 2 (signer rule 1) reads the threshold of the record, 2: one revealed rotation key is too few.",
		g.rotate(k.inc, rot{label: "alice-w rotation 1", op: "alice-op-2", rots: rots(4, 6), signers: sig("alice-rot-1", "alice-op-2")}), k.inc)
	k9("kel-history-snapshot-k9-declared-key",
		"the supplied key snapshot summarizes alice-w's inception and hard rotation 1, which declares alice-op-1; key_events holds a rotation 2 that names alice-op-1 again. Clause 3 reads the compromised list of the record: a declared key never comes back.",
		g.rotate(k.r1h, rot{label: "alice-w rotation 2 naming a declared key", op: "alice-op-1", rots: rots(7, 9), signers: sig("alice-rot-4", "alice-rot-5", "alice-op-1")}), k.inc, k.r1h)
	k9("kel-history-snapshot-k9-witness",
		"the supplied key snapshot summarizes alice-w's inception and rotation 1 (alice-op-2); key_events holds a witnessed rotation 2 whose witnesses are alice-op-2, witness-1 and witness-2. Clause 4 reads the op keys of the records: a witness is one of them.",
		g.rotate(k.r1, rot{label: "alice-w witnessed rotation 2 naming alice-op-2", op: "alice-op-3", rots: rots(7, 9),
			witnesses: g.wit(2, 86400, "alice-op-2", "witness-1", "witness-2"), signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")}), k.inc, k.r1)
	reuse := g.rotate(k.inc, rot{label: "alice-w rotation 1 committing to alice-op-1", op: "alice-op-2", rots: sig("alice-op-1", "alice-rot-4", "alice-rot-5"),
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	k9("kel-history-snapshot-k9-revealed-op-key",
		"the supplied key snapshot summarizes alice-w's inception (alice-op-1) and a rotation 1 (alice-op-2) that commits to alice-op-1, alice-rot-4 and alice-rot-5; key_events holds a rotation 2 signed by alice-op-1, alice-rot-4 and alice-op-3. Clause 2 (signer rule 4) reads the op keys of every record: a revealed rotation key is the op key of record 0.",
		g.rotate(reuse, rot{label: "alice-w rotation 2 revealing alice-op-1", op: "alice-op-3", rots: rots(7, 9), signers: sig("alice-op-1", "alice-rot-4", "alice-op-3")}), k.inc, reuse)

	// ------------------------------------------------------------------
	// KC: the members of a record that no vector changed alone (RFC-0002
	// §6.3)
	// ------------------------------------------------------------------
	sThreshold := set(snapshotOf(k.inc, k.r1), "records.1.next.threshold", canonical.Int(1))
	add("kel-history-snapshot-kc-threshold", "adversarial",
		"RFC-0002 §6.3 KC (next): the bundle of kel-soft-rotation; the supplied key snapshot has a record of rotation 1 whose next has the threshold 1 in place of 2, and the same digests. With it, one rotation key would authorize rotation 2: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]; her report in the null form.",
		wb(k.inc, k.r1), snaps(sThreshold), conflictA(sThreshold))
	// XX: alice-x (resource-owner) and bob-x (counterparty), both
	// witnessed and fresh.
	xx := g.wardedAgr("alice-x bob-x", "alice-x", "bob-x").Value()
	xxb := agreement.WithCheckpoints(agreement.WithKeyEvents(g.fullBundle(xx), kenvs(axInc, bxInc)),
		append(g.freshPair(axInc, wT1, wT2), g.freshPair(bxInc, wT1, wT2)...))
	x0 := snapshotOf(axInc)
	kcWitnesses := func(name, desc string, s canonical.Value) {
		add(name, "adversarial",
			"RFC-0002 §6.3 KC (witnesses), §7.1 KS0, §6.4: as kel-history-snapshot-kc-witnesses, where the record of alice-x's inception has "+desc+" INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-x]; her report in the null form; key_freshness has no entry for her (bob-x's only).",
			xxb, snaps(s),
			withSnaps(withFresh(withKeys(expIndet("E_KEY_SNAPSHOT_CONFLICT", agreement.VersionID(xx), []string{ax}), "fresh", []idReport{noReport(ax), g.report(bxInc, -1)}), freshE(bx, wT1)), s))
	}
	kcWitnesses("kel-history-snapshot-kc-witnesses-max-age", "another max_age, 3600 in place of 86400, and nothing else differs.",
		set(x0, "records.0.witnesses.max_age", canonical.Int(3600)))
	kcWitnesses("kel-history-snapshot-kc-witnesses-keys", "the keys of witness-1 and witness-2 only, and nothing else differs.",
		set(x0, "records.0.witnesses.keys", strVals(sortedIDs(g.didList(sig("witness-1", "witness-2"))))))
	added := snapRecord(k.inc)
	added.Witnesses = sw
	sAdded := canonicalSnapshot(aw, added)
	add("kel-history-snapshot-kc-witnesses-added", "adversarial",
		"RFC-0002 §6.3 KC (absent equals absent only): the bundle of kel-baseline, whose key_events holds alice-w's plain inception; the supplied key snapshot has a record of it with the witnesses of alice-x, as if it were a witnessed key event. INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]; her report in the null form; key_freshness [].",
		wb(k.inc), snaps(sAdded), withFresh(conflictA(sAdded)))

	// ------------------------------------------------------------------
	// Bounds and signature syntax at CP1 (RFC-0002 §5.11, §6.5; RFC-0004
	// §6.2)
	// ------------------------------------------------------------------
	cpb := func(c canonical.Value) canonical.Value {
		return agreement.WithCheckpoints(agreement.WithKeyEvents(g.fullBundle(xa), kenvs(axInc)), append(g.freshPair(axInc, wT1, wT2), c))
	}
	base := g.cp(axInc, "witness-3", wT3)
	add("witness-cp-sequence-65535", "indeterminate",
		"RFC-0002 §5.11, CP1, §7.6 KF3: alice-x's fresh checkpoints (witness-1, witness-2), then witness-3's checkpoint at "+wT3+" whose sequence is 65535, the maximum, and whose head no key event has. The element is well formed, so its evidence counts: INDETERMINATE E_KEY_STATE_CONFLICT, missing [alice-x]; key_freshness [{alice-x, conflict, null}].",
		cpb(g.cpOf(ax, 65535, fillerID("alice-x head at sequence 65535"), "witness-3", wT3)), none,
		withFresh(withKeys(expIndet("E_KEY_STATE_CONFLICT", xaID, []string{ax}), keyRevocation, one(g.report(axInc, -1))), conflictE(ax)))
	cp1 := func(name, desc, why string, c canonical.Value) {
		add(name, "invalid", "RFC-0002 §6.5 CP1: alice-x's fresh checkpoints (witness-1, witness-2), then witness-3's checkpoint "+desc+" (E_SCHEMA)."+why, cpb(c), none, expInvalid("E_SCHEMA"))
	}
	cp1("witness-cp-sequence-negative", "whose payload.sequence is -1, below the minimum 0", "", set(base, "payload.sequence", canonical.Int(-1)))
	cp1("witness-cp-alg-malformed", `whose signature.alg is "Ed 25519", with a space, which the syntax of RFC-0004 §6.2 excludes`,
		" CP5, which only notes, is for a well-formed name that the verifier does not support.",
		set(base, "signature.alg", S("Ed 25519")))
	cp1("witness-cp-value-malformed", `whose signature.value ends in "=", which the syntax of RFC-0004 §6.2 excludes`,
		" CP6 (E_SIGNATURE_ENCODING) is for a value of that syntax that does not encode a signature.",
		set(base, "signature.value", S(sigValue(base)+"=")))

	// ------------------------------------------------------------------
	// H4 runs K2 on a supplied element (RFC-0002 §6.6)
	// ------------------------------------------------------------------
	rejectedDID := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	vs = append(vs, agrVector{name: "history-usage-log-key-rejected", category: categoryUsage, at: verifyAt, usageError: true,
		desc:    fmt.Sprintf("RFC-0002 §6.6 H4: the supplied log holds only a rotation 1 of alice-w, signed by alice-rot-1, alice-rot-2 and alice-op-2, whose compromised list holds %s (RFC-0006 §6.5 entry 1), a key that K2 rejects (E_KEY). Its parent is not supplied: every element is checked on its own, and every key that it names, not only those that sign. The bundle is that of kel-baseline (VALID); the history is a usage error: no result.", identity.RejectedEncodings[0]),
		bundle:  pretty(wb(k.inc)),
		history: logs(keyLog(g.signKE(set(k.r1h.payload, "compromised", strVals([]string{rejectedDID})), "alice-rot-1", "alice-rot-2", "alice-op-2")))})
	return vs
}

// reviewNegotiationVectors returns the negotiation vector of the review.
func (g *gen) reviewNegotiationVectors() []negVector {
	f1, ab := g.fx.F1, []string{"alice", "bob"}
	s := g.scenario(g.contGenesis("f1"))
	e1 := s.join("alice", tm(11), nil)
	e2 := s.join("bob", tm(12), nil)
	e3 := s.propose("bob", tm(13), f1.vid, nil, e1, e2)
	relabelled := set(g.cont().f1Bundle, "spec", S(agreement.Spec))
	cand := g.cand(candSpec{v: f1.vid, props: []nev{e3}, participants: ab, status: pending, result: rp(expInvalid("E_SCHEMA"))})
	return []negVector{{
		name: "cont-proposed-f1-relabelled-bundle", category: "valid", at: verifyAt, fixture: fixtureRef("F1"),
		desc:   `RFC-0005 §9.8.1, §10.1, §17, RFC-0004 A1 (current mode), §4.1: cont-proposed-f1-original-bundle with the spec of F1's bundle changed to "warded/0.8"; the agreement and its consents keep "warded/0.7". Its run no longer halts at B1 and fails at A1: inner INVALID E_SCHEMA. Structure still reads the agreement in continuity mode: participants [alice, bob], version 1, agreement_id vid(F1). Outer VALID, UNDER_DISCUSSION; the candidate is PENDING: neither bundle label ever makes an earlier-labelled agreement ACCEPTED.`,
		bundle: s.bytes([]nev{e1, e2, e3}, []canonical.Value{relabelled}),
		exp:    s.expect("", outcome{state: stDiscussion, members: ab, heads: []nev{e3}, cands: []candExp{cand}}),
	}}
}

// review adds the request vector of the review: the chain of witness-owner
// for alice-w, whose adoption of witnesses is forked.
func (r *reqBuilder) review() {
	g := r.g
	L := func(v ...canonical.Value) []canonical.Value { return v }
	aw, inc := g.did("alice-w"), g.incs["alice-w"]
	adoption, _, fork := g.adoptionFork()
	l := g.link(g.rdel("alice-w", "agent-a", "alice-w owner"))
	q := r.leafReq(l.id)
	s := r.with(q)
	s.dels, s.stats, s.kes = L(l.env), L(g.status("alice-w", rqNB, []string{l.id}, nil)), kenvs(inc, adoption, fork)
	r.add("witness-owner-adoption-forked", "adversarial",
		"RFC-0007 QT2, RFC-0003 C15.2, RFC-0002 §6.4 Witnesses(X), §7.6 (Forks), §9.3, ADR-0012 (R4, clarification 9): the root is issued by alice-w to agent-a and signed, like her status, by alice-op-1, the op key of her plain inception; key_events also holds the witnessed rotation 1 by which she adopted witnesses and another rotation 1, signed by two of the rotation keys that the inception committed to; no checkpoints. The last event before the fork designates no witnesses, so QT2 finds her unwitnessed: VALID; owner alice-w; key_revocation unchecked, never fresh; report fork 1, tip the inception; key_basis [{alice-w, alice-op-1, superseded}]; key_freshness [].",
		nil, s.bytes(), reqOf(q.Value(), argsVerified).owned(aw, resR1, resR2).counted("fresh", []string{l.id}, times(rqNB)).
			keys("unchecked", []idReport{g.report(inc, 1)}, g.basis("alice-w", "alice-op-1", "superseded")).fresh())
}
