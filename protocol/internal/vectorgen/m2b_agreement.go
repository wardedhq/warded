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
	"github.com/wardedhq/warded/protocol/keylog"
)

// stOld is the issued_at of the statuses signed by a key that a hard
// rotation declares: older than the fresh statuses (stAt) but within
// max_age, so that only S8 makes them unusable.
const stOld = "2026-12-08T08:00:00Z"

// wardedAgr is the reference two-party agreement (twoParty) with the
// named owner (resource-owner) and counterparty, the commitment made by
// the counterparty, and a nonce fixed by label.
func (g *gen) wardedAgr(label, owner, counterparty string) agreement.Agreement {
	a := g.twoParty()
	a.Nonce = nonce("two-party " + label)
	a.Participants = []agreement.Participant{{Actor: g.did(owner), Role: "resource-owner"}, {Actor: g.did(counterparty), Role: "counterparty"}}
	a.Commitments = []agreement.Commitment{{ID: "c1", By: g.did(counterparty), Text: "Bob answers scheduling requests within 2 business days."}}
	return a
}

// kelVectors returns the M2b agreement vectors (testvectors/README.md,
// "Required coverage for M2b", agreements with did:warded actors). Every
// expected result is written by hand from RFC-0004 §8–§9 and RFC-0002
// §7; only identifiers are computed. Unless stated otherwise the
// participants are alice-w and bob, both consents are self-signed
// (alice-w's by alice-op-1), and key_events holds alice-w's inception.
func (g *gen) kelVectors() []agrVector {
	var vs []agrVector
	add := func(name, category, desc string, inv []string, bundle []byte, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, invariants: inv, at: verifyAt, bundle: bundle, exp: exp})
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
	sealedB := g.basis("alice-w", "alice-op-1", "sealed")
	// hard1 is a hard rotation 1 of alice-w declaring alice-op-1 (as r1h)
	// that also lists seals.
	hard1 := func(label string, seals ...string) kev {
		return g.rotate(k.inc, rot{label: label, op: "alice-op-2", rots: rots(4, 6), compromised: sig("alice-op-1"),
			seals: seals, signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	}

	// W: alice-w (resource-owner) and bob (counterparty).
	w := g.wardedAgr("alice-w", "alice-w", "bob").Value()
	wID := agreement.VersionID(w)
	awP := g.payload(w, "alice-w", "resource-owner")
	awBy := func(key string) canonical.Value { return g.signAs(awP, key) }
	awC := awBy("alice-op-1")
	bobC := g.consent(w, "bob", "counterparty")
	kb := func(consents []canonical.Value, kes ...kev) []byte {
		return pretty(agreement.WithKeyEvents(agreement.Bundle(w, consents...), kenvs(kes...)))
	}
	kbw := func(consents, dels, stats []canonical.Value, kes ...kev) []byte {
		return pretty(agreement.WithKeyEvents(agreement.BundleWith(w, consents, dels, stats), kenvs(kes...)))
	}
	valid := func(ids []idReport, bs ...basisEntry) expected {
		return withKeys(expValid(wID, "WITHIN_VALIDITY"), keyRevocation, ids, bs...)
	}
	// aliceOut: INDETERMINATE, alice-w's consent not counted (bob's is, so
	// key_revocation stays "unsupported").
	aliceOut := func(code string, ids []idReport, bs ...basisEntry) expected {
		return withKeys(expIndet(code, wID, []string{aw}), keyRevocation, ids, bs...)
	}
	// counted: INDETERMINATE with every consent counted (state ACCEPTED).
	counted := func(code string, ids []idReport, bs ...basisEntry) expected {
		e := expIndet(code, wID, []string{})
		e.State = ptr("ACCEPTED")
		return withKeys(e, keyRevocation, ids, bs...)
	}

	// ------------------------------------------------------------------
	// Judgements (RFC-0004 C9a, RFC-0002 §7.1)
	// ------------------------------------------------------------------
	add("kel-baseline", "valid",
		"RFC-0004 C9a, §9.3, RFC-0002 §7.1: participants alice-w (a did:warded, resource-owner) and bob (a did:key, counterparty); alice-w's consent is self-signed by alice-op-1, the op key of her inception, which key_events holds. VALID; key_revocation unsupported (bob is a did:key); identities one report (sequence 0, tip the inception, terminal false, fork null, compromised []); key_basis [] (alice-op-1 is current).",
		inv("NEG-003", "NEG-010"), kb(vals(awC, bobC), k.inc), valid(r0))

	// WW: alice-w and bob-w.
	ww := g.wardedAgr("alice-w bob-w", "alice-w", "bob-w").Value()
	wwID := agreement.VersionID(ww)
	wwAlice := g.consent(ww, "alice-w", "resource-owner")
	wwBob := g.consent(ww, "bob-w", "counterparty")
	rBoth := []idReport{g.report(k.inc, -1), g.report(binc, -1)}
	wwKB := func(consents, dels, stats []canonical.Value, kes ...kev) []byte {
		b := agreement.Bundle(ww, consents...)
		if dels != nil || stats != nil {
			b = agreement.BundleWith(ww, consents, dels, stats)
		}
		return pretty(agreement.WithKeyEvents(b, kenvs(kes...)))
	}
	add("kel-all-warded", "valid",
		"RFC-0004 §9.3, RFC-0002 §9.4: participants alice-w and bob-w, each consent self-signed by the op key of its inception, both inceptions in key_events. VALID; key_revocation unchecked (every counted participant is a did:warded); two reports sorted by identifier.",
		inv("NEG-010"), wwKB(vals(wwAlice, wwBob), nil, nil, k.inc, binc), withKeys(expValid(wwID, "WITHIN_VALIDITY"), "unchecked", rBoth))
	add("kel-all-warded-consent-missing", "indeterminate",
		"RFC-0004 §9.3, R2: as kel-all-warded without bob-w's consent. INDETERMINATE E_CONSENT_MISSING, missing [bob-w]; key_revocation still unchecked (only counted consents are considered: alice-w's); identities reports alice-w only (KeyState is never called for bob-w).",
		inv("NEG-002", "NEG-010"), wwKB(vals(wwAlice), nil, nil, k.inc, binc),
		withKeys(expIndet("E_CONSENT_MISSING", wwID, []string{bobW}), "unchecked", r0))
	wwD := g.dbase("alice-w", "agent-a", "alice-w root bob-w")
	wwD.Counterparties = []string{bobW}
	wwL := g.link(wwD)
	wwSt := g.status("alice-w", stAt, []string{wwL.id}, nil)
	wwAliceD := g.dconsent(ww, "alice-w", "resource-owner", "agent-a", wwL.id)
	wwEntry := authEntry{Participant: aw, Signer: g.did("agent-a"), Chain: []string{wwL.id}, StatusTimes: times(stAt)}
	add("kel-all-warded-delegated", "valid",
		"RFC-0004 §9.3, RFC-0002 §9.4: as kel-all-warded with alice-w's consent given by agent-a (a did:key) through a one-link chain issued by alice-w (counterparties [bob-w]) and signed by alice-op-1, with a fresh status of alice-w signed by alice-op-1; bob-w's consent self-signed. VALID; key_revocation still unchecked (delegates are not relied-on actors; agent-a is covered by delegation_revocation fresh); identities alice-w (D9, S8) and bob-w (C9a).",
		inv("NEG-003", "NEG-010"), wwKB(vals(wwAliceD, wwBob), vals(wwL.env), vals(wwSt), k.inc, binc),
		withAuth(withKeys(expValid(wwID, "WITHIN_VALIDITY"), "unchecked", rBoth), "fresh", wwEntry))

	add("kel-soft-rotation", "valid",
		"RFC-0002 §7.1 KS6, §7.5: alice-w's soft rotation 1 (alice-op-2) added to key_events; her consent is still signed by alice-op-1. VALID; key_basis [{alice-w, alice-op-1, superseded}]; report sequence 1, tip rotation 1.",
		inv("NEG-010"), kb(vals(awC, bobC), k.inc, k.r1), valid(one(g.report(k.r1, -1)), sup))
	add("kel-rotation-keeps-op-key", "valid",
		"RFC-0002 §5.3, §7.1 KS6: rotation 1 of alice-w keeps alice-op-1 as its op key. VALID; key_basis [] (alice-op-1 is the current key); report sequence 1.",
		inv(), kb(vals(awC, bobC), k.inc, k.r1k), valid(one(g.report(k.r1k, -1))))

	// Delegated: alice-w -> agent-a (counterparties [bob]), check=status.
	dP := g.dbase("alice-w", "agent-a", "alice-w root").Value()
	dID := authority.DelegationID(dP)
	dBy := func(key string) canonical.Value { return authority.SignDelegation(dP, g.actors[key].sk) }
	d1 := dBy("alice-op-1")
	awD := g.dconsent(w, "alice-w", "resource-owner", "agent-a", dID)
	stP := func(at string, active, revoked []string) canonical.Value {
		return authority.Status{Issuer: aw, IssuedAt: at, Active: active, Revoked: revoked}.Value()
	}
	stBy := func(p canonical.Value, key string) canonical.Value { return authority.SignStatus(p, g.actors[key].sk) }
	freshP := stP(stAt, []string{dID}, nil)      // the fresh status
	revokeP := stP(stOld, nil, []string{dID})    // lists the link in revoked
	activeOldP := stP(stOld, []string{dID}, nil) // lists the link in active, older
	entry := authEntry{Participant: aw, Signer: g.did("agent-a"), Chain: []string{dID}, StatusTimes: times(stAt)}
	validD := func(ids []idReport, bs ...basisEntry) expected { return withAuth(valid(ids, bs...), "fresh", entry) }

	add("kel-soft-rotation-delegated", "valid",
		"RFC-0002 §7.5, RFC-0004 D9, S8: soft rotation 1 of alice-w added, and alice-w's consent given by agent-a through a one-link chain (check=status) whose delegation and fresh status are both signed by alice-op-1. VALID; one key_basis entry {alice-w, alice-op-1, superseded} (D9 and S8 make identical judgements, listed once); report sequence 1.",
		inv("NEG-010"), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-1")), k.inc, k.r1), validD(one(g.report(k.r1, -1)), sup))
	add("kel-hard-rotation", "indeterminate",
		"RFC-0002 §7.1 KS5, RFC-0004 C9a: hard rotation 1 of alice-w (alice-op-2) declares alice-op-1, which signed her consent; no seal. INDETERMINATE E_KEY_COMPROMISED, state PROPOSED, missing [alice-w]; report sequence 1, compromised [alice-op-1].",
		inv("NEG-003"), kb(vals(awC, bobC), k.inc, k.r1h), aliceOut("E_KEY_COMPROMISED", rH))
	sealC := keylog.Seal(agreement.TagConsent, awP)
	r1hSealC := hard1("alice-w hard rotation 1 sealing the consent", sealC)
	add("kel-fixed-seal-consent", "valid",
		fmt.Sprintf("RFC-0002 §5.5, §7.1 KS5, RFC-0004 C9a (fixed seal): hard rotation 1 of alice-w declares alice-op-1 and lists the seal of alice-w's consent, signed by alice-op-1. The consent payload is %s; its seal, hashref(\"warded/v1/statement-seal\", {\"tag\": \"warded/v1/consent\", \"payload\": payload}), is %s. VALID: the consent counts; key_basis [{alice-w, alice-op-1, sealed}]; report sequence 1, compromised [alice-op-1].",
			canonical.Encode(awP), sealC),
		inv("NEG-003"), kb(vals(awC, bobC), k.inc, r1hSealC), valid(one(g.report(r1hSealC, -1, "alice-op-1")), sealedB))
	add("kel-declaration-in-rotation-2", "indeterminate",
		"RFC-0002 §7.1 KS5, ADR-0009 scenario S4: soft rotation 1, then rotation 2 (alice-op-3) declaring alice-op-1. INDETERMINATE E_KEY_COMPROMISED, missing [alice-w]; report sequence 2, compromised [alice-op-1].",
		inv(), kb(vals(awC, bobC), k.inc, k.r1, k.r2h), aliceOut("E_KEY_COMPROMISED", one(g.report(k.r2h, -1, "alice-op-1"))))
	add("kel-declaration-withheld", "valid",
		"RFC-0002 §9.3, ADR-0009 scenario S4: the bundle of kel-declaration-in-rotation-2 with rotation 2 withheld (the same bytes as kel-soft-rotation, kept as a named vector for the rule): a verifier sees only the key events presented. VALID, key_basis [{alice-w, alice-op-1, superseded}], report sequence 1.",
		inv("NEG-010"), kb(vals(awC, bobC), k.inc, k.r1), valid(one(g.report(k.r1, -1)), sup))
	add("kel-hard-rotation-resigned", "valid",
		"RFC-0002 §7.1 KS6, §5.5: after hard rotation 1 declaring alice-op-1, the same consent payload re-signed by alice-op-2, the current key. VALID; key_basis []; report compromised [alice-op-1].",
		inv(), kb(vals(awBy("alice-op-2"), bobC), k.inc, k.r1h), valid(rH))
	add("kel-hard-rotation-both-copies", "invalid",
		"RFC-0004 C5: after hard rotation 1, alice-w's consent signed by alice-op-1 and the same payload re-signed by alice-op-2, both in consents. Two consents of one participant (E_DUPLICATE_CONSENT), before any key state is computed.",
		inv(), kb(vals(awC, awBy("alice-op-2"), bobC), k.inc, k.r1h), expInvalid("E_DUPLICATE_CONSENT"))
	r2t := g.rotate(k.r1, rot{label: "alice-w terminal rotation 2", signers: sig("alice-rot-4", "alice-rot-5")})
	add("kel-terminal-superseded", "valid",
		"RFC-0002 §5.3, §7.1 KS6, §9.6: rotation 1, then a terminal rotation 2 (no key, no next, signed by alice-rot-4 and alice-rot-5); alice-w's consent signed by alice-op-2. VALID; key_basis [{alice-w, alice-op-2, superseded}] (a terminal tip has no current key); report sequence 2, terminal true.",
		inv(), kb(vals(awBy("alice-op-2"), bobC), k.inc, k.r1, r2t), valid(one(g.report(r2t, -1)), g.basis("alice-w", "alice-op-2", "superseded")))
	add("kel-terminal-key-unknown", "indeterminate",
		"RFC-0002 §7.1 KS3: as kel-terminal-superseded with the consent signed by alice-op-3, which no key event of alice-w introduces. INDETERMINATE E_KEY_UNKNOWN, missing [alice-w].",
		inv("NEG-003"), kb(vals(awBy("alice-op-3"), bobC), k.inc, k.r1, r2t), aliceOut("E_KEY_UNKNOWN", one(g.report(r2t, -1))))

	// ------------------------------------------------------------------
	// Missing and conflicting key state (RFC-0002 §7.1)
	// ------------------------------------------------------------------
	add("kel-no-key-events", "indeterminate",
		"RFC-0002 §7.1 KS1: the baseline without a key_events member (equivalent to []). INDETERMINATE E_KEL_MISSING, missing [alice-w]; alice-w reported with tip, sequence, terminal and fork null and compromised [].",
		inv("NEG-003"), pretty(agreement.Bundle(w, awC, bobC)), aliceOut("E_KEL_MISSING", one(noReport(aw))))
	add("kel-gap", "indeterminate",
		"RFC-0002 §7.1 KS2: the inception and rotation 2 of alice-w without rotation 1 (a gap). INDETERMINATE E_KEL_MISSING, missing [alice-w]; report from the inception (sequence 0).",
		inv(), kb(vals(awC, bobC), k.inc, k.r2), aliceOut("E_KEL_MISSING", r0))
	add("kel-key-unknown", "indeterminate",
		"RFC-0002 §7.1 KS3: alice-w's consent signed by alice-op-2 with only her inception in key_events. INDETERMINATE E_KEY_UNKNOWN, missing [alice-w].",
		inv("NEG-003"), kb(vals(awBy("alice-op-2"), bobC), k.inc), aliceOut("E_KEY_UNKNOWN", r0))
	add("kel-fork-superseded", "valid",
		"RFC-0002 §6.4, §7.1 KS6: a fork at sequence 1 (rotation 1 signed by alice-rot-1 and alice-rot-2 naming alice-op-2; another rotation 1 signed by alice-rot-2 and alice-rot-3 naming alice-op-4); the consent signed by alice-op-1, introduced before the fork. VALID; key_basis [{alice-w, alice-op-1, superseded}] (no current key after a fork); report fork 1, tip the inception.",
		inv(), kb(vals(awC, bobC), k.inc, k.r1, k.r1b), valid(rFork, sup))
	add("kel-fork-duplicity", "indeterminate",
		"RFC-0002 §7.1 KS4: the fork of kel-fork-superseded with the consent signed by alice-op-2, which only one branch introduces. INDETERMINATE E_KEL_DUPLICITY, missing [alice-w]; report fork 1.",
		inv("NEG-003"), kb(vals(awBy("alice-op-2"), bobC), k.inc, k.r1, k.r1b), aliceOut("E_KEL_DUPLICITY", rFork))
	rForkH := one(g.report(k.inc, 1, "alice-op-1"))
	add("kel-fork-declaration", "indeterminate",
		"RFC-0002 §6.4, §7.1 KS5: a fork at sequence 1 whose first branch is hard rotation 1 declaring alice-op-1; consent signed by alice-op-1. Compromised is the union over all branches: INDETERMINATE E_KEY_COMPROMISED, missing [alice-w]; report fork 1, compromised [alice-op-1].",
		inv(), kb(vals(awC, bobC), k.inc, k.r1h, k.r1b), aliceOut("E_KEY_COMPROMISED", rForkH))
	add("kel-fork-declaration-sealed", "indeterminate",
		"RFC-0002 §6.4 Seals, §7.1 KS5: as kel-fork-declaration with the declaring branch also listing the seal of the consent (the rotation of kel-fixed-seal-consent). Seals after a fork are ignored: still E_KEY_COMPROMISED.",
		inv(), kb(vals(awC, bobC), k.inc, r1hSealC, k.r1b), aliceOut("E_KEY_COMPROMISED", rForkH))
	add("kel-forgery", "adversarial",
		"RFC-0002 §9.5, RFC-0004 C6, C9a: a consent for alice-w signed by mallory-op (a valid signature by a key of Mallory). INDETERMINATE E_KEY_UNKNOWN, not E_SIGNER_MISMATCH: the signer of a did:warded is judged against the key events.",
		inv("NEG-003"), kb(vals(awBy("mallory-op"), bobC), k.inc), aliceOut("E_KEY_UNKNOWN", r0))
	add("kel-forgery-with-key-events", "adversarial",
		"RFC-0002 §9.5: as kel-forgery with the valid inception of mallory-w (op key mallory-op) added to key_events. Still E_KEY_UNKNOWN: the key events of one identity never establish a key for another; mallory-w is not judged, so not reported.",
		inv("NEG-003"), kb(vals(awBy("mallory-op"), bobC), k.inc, g.incs["mallory-w"]), aliceOut("E_KEY_UNKNOWN", r0))

	// Overlapping conditions: the first matching rule of KeyState.
	add("kel-overlap-gap-before-unknown-key", "indeterminate",
		"RFC-0002 §7.1 (first match): a gap (rotation 2 without rotation 1) and a consent signed by mallory-op. KS2 before KS3: E_KEL_MISSING, not E_KEY_UNKNOWN.",
		inv(), kb(vals(awBy("mallory-op"), bobC), k.inc, k.r2), aliceOut("E_KEL_MISSING", r0))
	r2w := g.rotate(k.r1h, rot{label: "alice-w withheld rotation 2", op: "alice-op-3", rots: rots(7, 9), signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	r3d := g.rotate(r2w, rot{label: "alice-w dangling rotation 3", op: "alice-op-4", rots: rots(10, 12), signers: sig("alice-rot-7", "alice-rot-8", "alice-op-4")})
	add("kel-overlap-gap-before-compromised", "indeterminate",
		"RFC-0002 §7.1 (first match): hard rotation 1 declaring alice-op-1 and a rotation 3 whose parent, rotation 2, is withheld; the consent signed by alice-op-1. KS2 before KS5: E_KEL_MISSING, not E_KEY_COMPROMISED; report sequence 1, compromised [alice-op-1].",
		inv(), kb(vals(awC, bobC), k.inc, k.r1h, r3d), aliceOut("E_KEL_MISSING", rH))
	add("kel-overlap-unknown-key-before-fork", "indeterminate",
		"RFC-0002 §7.1 (first match): the fork at sequence 1 of kel-fork-superseded and a consent signed by mallory-op. KS3 before KS4: E_KEY_UNKNOWN, not E_KEL_DUPLICITY.",
		inv(), kb(vals(awBy("mallory-op"), bobC), k.inc, k.r1, k.r1b), aliceOut("E_KEY_UNKNOWN", rFork))
	r2decl := g.rotate(k.r1, rot{label: "alice-w rotation 2 declaring alice-op-2", op: "alice-op-3", rots: rots(7, 9),
		compromised: sig("alice-op-2"), signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	add("kel-overlap-fork-before-compromised", "indeterminate",
		"RFC-0002 §7.1 (first match): a fork at sequence 1 (rotation 1 naming alice-op-2, and the rotation 1 naming alice-op-4); on the first branch, rotation 2 declares alice-op-2, the op key its parent introduced; the consent signed by alice-op-2. KS4 before KS5: E_KEL_DUPLICITY, not E_KEY_COMPROMISED; report fork 1, compromised [alice-op-2].",
		inv(), kb(vals(awBy("alice-op-2"), bobC), k.inc, k.r1, k.r1b, r2decl), aliceOut("E_KEL_DUPLICITY", one(g.report(k.inc, 1, "alice-op-2"))))
	r1Seal := g.rotate(k.inc, rot{label: "alice-w rotation 1 sealing the consent", op: "alice-op-2", rots: rots(4, 6), seals: sig(sealC),
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	r2A := g.rotate(r1Seal, rot{label: "alice-w branch A rotation 2", op: "alice-op-3", rots: rots(7, 9), signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	r2B := g.rotate(r1Seal, rot{label: "alice-w branch B rotation 2", op: "alice-op-4", rots: rots(10, 12), signers: sig("alice-rot-5", "alice-rot-6", "alice-op-4")})
	r3A := g.rotate(r2A, rot{label: "alice-w branch A terminal rotation 3", compromised: sig("alice-op-3"), signers: sig("alice-rot-7", "alice-rot-8")})
	add("kel-overlap-fork-before-sealed", "indeterminate",
		"RFC-0002 §7.1 (first match): soft rotation 1 lists the seal of the consent; a fork at sequence 2 (rotation 2 naming alice-op-3, and another naming alice-op-4); on the first branch a terminal rotation 3 declares alice-op-3; the consent signed by alice-op-3. Without KS4 the judgement would be ok(sealed) (alice-op-3 compromised, the seal in Seals, since rotation 1 precedes the fork); KS4 comes first: E_KEL_DUPLICITY. Report fork 2, tip rotation 1, compromised [alice-op-3].",
		inv(), kb(vals(awBy("alice-op-3"), bobC), k.inc, r1Seal, r2A, r2B, r3A), aliceOut("E_KEL_DUPLICITY", one(g.report(r1Seal, 2, "alice-op-3"))))

	// ------------------------------------------------------------------
	// Delegations and statuses (RFC-0004 D9, S8, RevokedSet, C10, C14a)
	// ------------------------------------------------------------------
	add("kel-delegation", "valid",
		"RFC-0004 D9, S8: alice-w's consent given by agent-a through a one-link chain issued by alice-w (check=status), the delegation and a fresh status of alice-w both signed by alice-op-1. VALID; one authority entry with participant alice-w; key_basis []. With a rotation 1 naming agent-a this bundle is kel-party-key-promotion.",
		inv("NEG-003", "NEG-010"), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-1")), k.inc), validD(r0))
	add("kel-delegation-compromised", "indeterminate",
		"RFC-0004 D9, C10: after hard rotation 1 declaring alice-op-1, the delegation signed by alice-op-1 and the fresh status by alice-op-2. D9 records E_KEY_COMPROMISED (the delegation is unusable), C10 notes it when the chain reaches the delegation. INDETERMINATE E_KEY_COMPROMISED, the consent not counted: missing [alice-w], authority [].",
		inv("NEG-003"), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-2")), k.inc, k.r1h), aliceOut("E_KEY_COMPROMISED", rH))
	add("kel-revoking-status-own-key", "valid",
		"RFC-0003 §8 RevokedSet, RFC-0004 S8, ADR-0009 confirmation 10: after hard rotation 1 declaring alice-op-1, the delegation and the fresh status signed by alice-op-2, plus a status of alice-w issued earlier, signed by alice-op-1, that lists the link in revoked. S8 adds no note (alice-op-1 is in the issuer's chain), and the revoked list of a status not judged ok counts only for delegations signed by its own key. VALID, no revocation.",
		inv("NEG-010"), kbw(vals(awD, bobC), vals(dBy("alice-op-2")), vals(stBy(freshP, "alice-op-2"), stBy(revokeP, "alice-op-1")), k.inc, k.r1h), validD(rH))
	r1hSealSt := hard1("alice-w hard rotation 1 sealing the revoking status", keylog.Seal(authority.TagRevocationStatus, revokeP))
	add("kel-revoking-status-sealed", "invalid",
		"RFC-0003 §8 RevokedSet, RFC-0004 S8, C14: as kel-revoking-status-own-key with hard rotation 1 also listing the seal of the alice-op-1 status. A sealed status is judged ok and revokes every delegation of its issuer: INVALID E_REVOKED.",
		inv(), kbw(vals(awD, bobC), vals(dBy("alice-op-2")), vals(stBy(freshP, "alice-op-2"), stBy(revokeP, "alice-op-1")), k.inc, r1hSealSt), expInvalid("E_REVOKED"))
	sealD := keylog.Seal(authority.TagDelegation, dP)
	r1hSealD := hard1("alice-w hard rotation 1 sealing the delegation", sealD)
	add("kel-declared-key-revokes-own", "invalid",
		"RFC-0003 §8 RevokedSet, RFC-0002 §7.4, C14: hard rotation 1 declares alice-op-1 and seals the delegation signed by alice-op-1 (judged ok(sealed) at D9); the fresh status signed by alice-op-2; plus an unsealed status signed by alice-op-1 that lists the link in revoked. A declared key still revokes what it signed: INVALID E_REVOKED.",
		inv(), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-2"), stBy(revokeP, "alice-op-1")), k.inc, r1hSealD), expInvalid("E_REVOKED"))
	add("kel-resigned-delegation-out-of-reach", "valid",
		"RFC-0003 §8 RevokedSet, RFC-0002 §7.4: kel-declared-key-revokes-own with the delegation re-signed by alice-op-2 instead of sealed (same payload, same delegation_id; the same bytes as kel-revoking-status-own-key, kept as a named vector for the rule). The re-signed copy is out of the declared key's reach: VALID, no revocation.",
		inv(), kbw(vals(awD, bobC), vals(dBy("alice-op-2")), vals(stBy(freshP, "alice-op-2"), stBy(revokeP, "alice-op-1")), k.inc, k.r1h), validD(rH))
	add("kel-stale-own-key-status", "indeterminate",
		"RFC-0004 S8, C15: after hard rotation 1, the delegation signed by alice-op-2 and, as the only status, one issued earlier (still within max_age) signed by alice-op-1 that lists the link in active. S8 adds no note (alice-op-1 is in the issuer's chain) and only usable statuses give freshness: INDETERMINATE E_REVOCATION_STALE (C15), the consent not counted.",
		inv("NEG-010"), kbw(vals(awD, bobC), vals(dBy("alice-op-2")), vals(stBy(activeOldP, "alice-op-1")), k.inc, k.r1h), aliceOut("E_REVOCATION_STALE", rH))
	add("kel-stale-own-key-status-fresh-added", "valid",
		"RFC-0004 S8, C15: kel-stale-own-key-status with a fresh status signed by alice-op-2 added. VALID; the older alice-op-1 status is ignored; status_times [the fresh status's issued_at].",
		inv("NEG-010"), kbw(vals(awD, bobC), vals(dBy("alice-op-2")), vals(stBy(activeOldP, "alice-op-1"), stBy(freshP, "alice-op-2")), k.inc, k.r1h), validD(rH))
	sealSt := keylog.Seal(authority.TagRevocationStatus, freshP)
	r1hSeals := hard1("alice-w hard rotation 1 sealing the delegation and the status", sealD, sealSt)
	add("kel-fixed-seals-delegation-status", "valid",
		fmt.Sprintf("RFC-0002 §5.5, §7.1 KS5, RFC-0004 D9, S8 (fixed seals): hard rotation 1 of alice-w declares alice-op-1 and lists the seals of the delegation and of the fresh status, both signed by alice-op-1. The delegation payload is %s, with seal(\"warded/v1/delegation\", payload) = %s; the status payload is %s, with seal(\"warded/v1/revocation-status\", payload) = %s. VALID; one key_basis entry {alice-w, alice-op-1, sealed}.",
			canonical.Encode(dP), sealD, canonical.Encode(freshP), sealSt),
		inv("NEG-010"), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-1")), k.inc, r1hSeals), validD(one(g.report(r1hSeals, -1, "alice-op-1")), sealedB))
	add("kel-fork-status-own-key", "valid",
		"RFC-0003 §8 RevokedSet, ADR-0009 confirmation 10: a fork at sequence 1; the delegation and the fresh status signed by alice-op-1 (judged ok(superseded)), plus a status signed by alice-op-2, which only one branch introduces, listing the link in revoked. S8 judges it E_KEL_DUPLICITY; its key is in the issuer's chain, so no note, and its revoked list counts only for delegations signed by alice-op-2. VALID, no revocation and no note.",
		inv(), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-1"), stBy(revokeP, "alice-op-2")), k.inc, k.r1, k.r1b), validD(rFork, sup))
	bobWD := g.dbase("bob-w", "agent-b", "bob-w unused")
	bobWD.Roles = []string{"counterparty"}
	bobWD.Counterparties = []string{aw}
	bobWL := g.link(bobWD)
	add("kel-unused-delegation-key-events-missing", "valid",
		"RFC-0004 D9, §9.3: the baseline plus an unused delegation issued by bob-w (signed by bob-op-1) without key events of bob-w. D9 records E_KEL_MISSING without a note. VALID; identities also reports bob-w, an issuer that is not a participant, with tip, sequence, terminal and fork null.",
		inv(), kbw(vals(awC, bobC), vals(bobWL.env), vals(), k.inc), valid([]idReport{g.report(k.inc, -1), noReport(bobW)}))
	add("kel-unused-delegation-alg-x", "indeterminate",
		`RFC-0004 D6, §9.3: kel-unused-delegation-key-events-missing with the delegation's alg "X". INDETERMINATE E_UNSUPPORTED_ALG (D6), state ACCEPTED; bob-w absent from identities (KeyState is not called for it).`,
		inv(), kbw(vals(awC, bobC), vals(set(bobWL.env, "signature.alg", S("X"))), vals(), k.inc), counted("E_UNSUPPORTED_ALG", r0))
	malSt := authority.SignStatus(stP(stAt, nil, []string{dID}), g.actors["mallory-op"].sk)
	add("kel-status-forged", "adversarial",
		"RFC-0004 S8, RFC-0003 §8: kel-delegation plus a status naming alice-w as issuer, signed by mallory-op, that lists the link in revoked. mallory-op is not in alice-w's chain: S8 notes E_KEY_UNKNOWN and the status revokes nothing. INDETERMINATE E_KEY_UNKNOWN, the consent counted, state ACCEPTED.",
		inv("NEG-003"), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-1"), malSt), k.inc),
		withAuth(counted("E_KEY_UNKNOWN", r0), "fresh", entry))

	// C14a (RFC-0003 §7.7).
	bL := g.link(authority.Delegation{Issuer: g.did("bob"), Audience: g.did("alice-op-1"), Nonce: nonce("delegation bob to alice-op-1"),
		Actions: []string{authority.ActionConsent}, Roles: []string{"counterparty"}, Counterparties: []string{aw},
		NotBefore: dNB, NotAfter: dNA, Check: authority.CheckStatus, MaxAge: dayAge})
	add("kel-party-key-counterparty-delegate", "adversarial",
		"RFC-0004 C14a, RFC-0003 §7.7: bob's consent given by alice-op-1, the op key of the participant alice-w, through a one-link chain issued by bob (counterparties [alice-w]) with a fresh status. INDETERMINATE E_PARTY_KEY, bob's consent not counted: missing [bob]; key_revocation unchecked (the only counted participant is alice-w).",
		inv("NEG-003"), kbw(vals(awC, g.dconsent(w, "bob", "counterparty", "alice-op-1", bL.id)), vals(bL.env), vals(g.status("bob", stAt, []string{bL.id}, nil)), k.inc),
		withKeys(expIndet("E_PARTY_KEY", wID, []string{g.did("bob")}), "unchecked", r0))
	oL := g.link(g.dbase("alice-w", "alice-op-1", "alice-w to alice-op-1"))
	add("kel-party-key-own-op-key", "adversarial",
		"RFC-0004 C14a: alice-w's consent given by alice-op-1, her own op key, through a one-link chain issued by alice-w and signed by alice-op-1, with a fresh status. INDETERMINATE E_PARTY_KEY, missing [alice-w].",
		inv("NEG-003"), kbw(vals(g.dconsent(w, "alice-w", "resource-owner", "alice-op-1", oL.id), bobC), vals(oL.env), vals(g.status("alice-w", stAt, []string{oL.id}, nil)), k.inc),
		aliceOut("E_PARTY_KEY", r0))
	r1Agent := g.rotate(k.inc, rot{label: "alice-w rotation 1 naming agent-a", op: "agent-a", rots: rots(4, 6), signers: sig("alice-rot-1", "alice-rot-2", "agent-a")})
	add("kel-party-key-promotion", "adversarial",
		"RFC-0004 C14a, RFC-0003 §7.7 (promotion): the bundle of kel-delegation (VALID) with a rotation 1 of alice-w whose op key is agent-a, the delegate. The delegation and status signed by alice-op-1 are judged ok(superseded), but a link audience is now an op key of a did:warded participant: INDETERMINATE E_PARTY_KEY, missing [alice-w].",
		inv(), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-1")), k.inc, r1Agent), aliceOut("E_PARTY_KEY", one(g.report(r1Agent, -1)), sup))
	b1Agent := g.bob1("bob-w rotation 1 naming agent-a", "agent-a")
	add("kel-party-key-collusion", "adversarial",
		"RFC-0004 C14a, RFC-0003 §7.7 (collusion): the bundle of kel-all-warded-delegated (VALID) with a rotation 1 of bob-w whose op key is agent-a, alice-w's delegate. INDETERMINATE E_PARTY_KEY, missing [alice-w] (a rotation that makes a delegate an op key adds a note, never an INVALID code; ADR-0009, confirmation 6); bob-w's consent, signed by bob-op-1, judged ok(superseded); key_revocation unchecked.",
		inv(), wwKB(vals(wwAliceD, wwBob), vals(wwL.env), vals(wwSt), k.inc, binc, b1Agent),
		withKeys(expIndet("E_PARTY_KEY", wwID, []string{aw}), "unchecked", []idReport{g.report(k.inc, -1), g.report(b1Agent, -1)}, g.basis("bob-w", "bob-op-1", "superseded")))
	scD := wwD
	scD.Nonce = nonce("delegation alice-w root bob-op-1")
	scD.Counterparties = []string{g.did("bob-op-1")}
	scL := g.link(scD)
	add("kel-scope-counterparty-op-key", "adversarial",
		"RFC-0004 C13, RFC-0003 §7.3: participants alice-w and bob-w; alice-w's consent given by agent-a under a root whose counterparties caveat lists bob-op-1, bob-w's op key, instead of bob-w. An op key is not the identity: INVALID E_SCOPE.",
		inv("NEG-005"), wwKB(vals(g.dconsent(ww, "alice-w", "resource-owner", "agent-a", scL.id), wwBob), vals(scL.env), vals(g.status("alice-w", stAt, []string{scL.id}, nil)), k.inc, binc),
		expInvalid("E_SCOPE"))
	nrRoot := g.dbase("alice-w", "alice-op-1", "alice-w root to alice-op-1 delegate 1")
	nrRoot.Delegate = 1
	nrChain := g.chain(nrRoot, g.dbase("alice-w", "agent-a", "alice-w link below alice-op-1"))
	add("kel-nonroot-link-issued-by-warded", "adversarial",
		"RFC-0004 C11, RFC-0003 §7.2: a chain alice-w -> alice-op-1 (delegate 1), then a link issued by alice-w (signed by alice-op-1) to agent-a, who signs alice-w's consent. A did:warded can only issue a root: the second link's issuer, alice-w, is not the first link's audience, alice-op-1. INVALID E_AUTHORITY_CHAIN.",
		inv("NEG-005"), kbw(vals(g.dconsent(w, "alice-w", "resource-owner", "agent-a", nrChain[1].id), bobC), envs(nrChain), vals(g.status("alice-w", stAt, sortedIDs(ids(nrChain)), nil)), k.inc),
		expInvalid("E_AUTHORITY_CHAIN"))

	// ------------------------------------------------------------------
	// Forms and keys (RFC-0002 §3.3, W1; RFC-0004 C1, C6, D1, D5, S1, S4)
	// ------------------------------------------------------------------
	add("kel-schema-consent-signature-key-warded", "invalid",
		"RFC-0004 C1, §6.2, RFC-0002 §3.3: alice-w's consent whose signature.key is alice-w itself (a did:warded); a signature key is always a did:key (E_SCHEMA).",
		inv(), kb(vals(set(awC, "signature.key", S(aw)), bobC), k.inc), expInvalid("E_SCHEMA"))
	add("kel-schema-delegation-signature-key-warded", "invalid",
		"RFC-0004 D1, RFC-0003 §4: the delegation of kel-delegation with signature.key alice-w (a did:warded) (E_SCHEMA).",
		inv(), kbw(vals(awD, bobC), vals(set(d1, "signature.key", S(aw))), vals(stBy(freshP, "alice-op-1")), k.inc), expInvalid("E_SCHEMA"))
	add("kel-schema-status-signature-key-warded", "invalid",
		"RFC-0004 S1, RFC-0003 §5: the status of kel-delegation with signature.key alice-w (a did:warded) (E_SCHEMA).",
		inv(), kbw(vals(awD, bobC), vals(d1), vals(set(stBy(freshP, "alice-op-1"), "signature.key", S(aw))), k.inc), expInvalid("E_SCHEMA"))
	audD := g.dbase("alice-w", "agent-a", "alice-w root audience bob-w")
	audD.Audience = bobW
	add("kel-schema-delegation-audience-warded", "invalid",
		"RFC-0004 D1, RFC-0003 §4.1, RFC-0002 §3.3: the baseline plus an unused delegation of alice-w whose audience is bob-w; an audience is always a did:key (E_SCHEMA).",
		inv(), kbw(vals(awC, bobC), vals(authority.SignDelegation(audD.Value(), g.actors["alice-op-1"].sk)), vals(), k.inc), expInvalid("E_SCHEMA"))
	upper := identity.DIDWardedPrefix + strings.ToUpper(aw[len(identity.DIDWardedPrefix):])
	badAgr := set(w, "participants.0.actor", S(upper))
	add("kel-schema-participant-w1", "invalid",
		"RFC-0004 A1, RFC-0002 §2.2 W1: the agreement's first participant is alice-w's identifier with uppercase hex digits (E_SCHEMA); bob's consent to that agreement.",
		inv(), pretty(agreement.WithKeyEvents(agreement.Bundle(badAgr, g.consent(badAgr, "bob", "counterparty")), kenvs(k.inc))), expInvalid("E_SCHEMA"))
	add("kel-schema-delegation-issuer-w1", "invalid",
		"RFC-0004 D1, W1: the baseline plus an unused delegation whose issuer is alice-w's identifier without its last hex digit (63 digits), signed by alice-op-1 (E_SCHEMA).",
		inv(), kbw(vals(awC, bobC), vals(authority.SignDelegation(set(dP, "issuer", S(aw[:len(aw)-1])), g.actors["alice-op-1"].sk)), vals(), k.inc), expInvalid("E_SCHEMA"))
	add("kel-schema-status-issuer-w1", "invalid",
		"RFC-0004 S1, W1: kel-delegation plus a status whose issuer is alice-w's identifier followed by one more hex digit (65 digits), signed by alice-op-1 (E_SCHEMA).",
		inv(), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-1"), stBy(set(freshP, "issuer", S(aw+"0")), "alice-op-1")), k.inc), expInvalid("E_SCHEMA"))
	rejected := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	add("kel-key-consent-rejected", "invalid",
		fmt.Sprintf("RFC-0004 C6: alice-w's self-signed consent whose signature.key is %s (RFC-0006 §6.5 entry 1), rejected before any key state is computed (E_KEY).", identity.RejectedEncodings[0]),
		inv(), kb(vals(set(awC, "signature.key", S(rejected)), bobC), k.inc), expInvalid("E_KEY"))
	add("kel-key-delegation-rejected", "invalid",
		fmt.Sprintf("RFC-0004 D5: the delegation of kel-delegation (issuer alice-w) with signature.key %s (RFC-0006 §6.5 entry 1) (E_KEY).", identity.RejectedEncodings[0]),
		inv(), kbw(vals(awD, bobC), vals(set(d1, "signature.key", S(rejected))), vals(stBy(freshP, "alice-op-1")), k.inc), expInvalid("E_KEY"))
	add("kel-key-status-rejected", "invalid",
		fmt.Sprintf("RFC-0004 S4: the status of kel-delegation (issuer alice-w) with signature.key %s (RFC-0006 §6.5 entry 1) (E_KEY).", identity.RejectedEncodings[0]),
		inv(), kbw(vals(awD, bobC), vals(d1), vals(set(stBy(freshP, "alice-op-1"), "signature.key", S(rejected))), k.inc), expInvalid("E_KEY"))

	// ------------------------------------------------------------------
	// Amendments (RFC-0004 A7.4)
	// ------------------------------------------------------------------
	v1A := g.twoParty()
	v1 := v1A.Value()
	added := nextVersion(v1A, "two-party v2 alice-w added", "2026-12-08T11:00:00Z")
	added.Participants = append(added.Participants, agreement.Participant{Actor: aw, Role: "successor"})
	addedV := added.Value()
	add("kel-amend-warded-added", "valid",
		"RFC-0004 A7.4, §10.2: a version 2 of the two-party agreement (alice and bob, did:keys) that adds alice-w (role successor) beside alice, with lineage [V1], the three consents and alice-w's inception. VALID; lineage [V1]; identities alice-w.",
		inv("AN-004"), pretty(agreement.WithKeyEvents(g.fullVersionBundle(addedV, []canonical.Value{v1}), kenvs(k.inc))),
		withKeys(lineageOf(expValid(agreement.VersionID(addedV), "WITHIN_VALIDITY"), agreement.VersionID(v1)), keyRevocation, r0))
	replaced := nextVersion(v1A, "two-party v2 alice replaced by alice-w", "2026-12-08T11:00:00Z")
	replaced.Participants = []agreement.Participant{{Actor: aw, Role: "resource-owner"}, {Actor: g.did("bob"), Role: "counterparty"}}
	add("kel-amend-warded-replaces-key", "invalid",
		"RFC-0004 A7.4: a version 2 of the two-party agreement that replaces alice (a did:key) by alice-w: a did:warded is another actor, so alice is dropped (E_PARTICIPANT_DROPPED).",
		inv("AN-004", "NEG-006"), pretty(agreement.WithKeyEvents(g.fullVersionBundle(replaced.Value(), []canonical.Value{v1}), kenvs(k.inc))), expInvalid("E_PARTICIPANT_DROPPED"))

	// ------------------------------------------------------------------
	// Key event defects in a bundle: K1–K9 validate every element.
	// ------------------------------------------------------------------
	defect := func(name, code, what string, elems ...canonical.Value) {
		b := agreement.WithKeyEvents(agreement.Bundle(w, awC, bobC), append([]canonical.Value{k.inc.env}, elems...))
		add(name, "invalid", fmt.Sprintf("RFC-0004 K1–K9, RFC-0002 §6: the baseline with key_events holding alice-w's inception and %s (%s).", what, code),
			inv(), pretty(b), expInvalid(code))
	}
	r1P := k.r1.payload
	r1sigs := sigsOf(k.r1.env)
	bincSigs := sigsOf(binc.env)
	defect("kel-defect-schema-unrelated", "E_SCHEMA", "the inception of bob-w, whom no statement names, with a spec member (K1)",
		g.signKE(set(binc.payload, "spec", S("warded/0.6")), "bob-op-1"))
	defect("kel-defect-key-unrelated", "E_KEY", fmt.Sprintf("an inception of bob-w whose op key is %s (RFC-0006 §6.5 entry 1), signed by bob-op-1 (K2)", identity.RejectedEncodings[0]),
		g.signKE(set(binc.payload, "key", S(rejected)), "bob-op-1"))
	defect("kel-defect-duplicate-unrelated", "E_DUPLICATE_KEY_EVENT", "the inception of bob-w twice (K3)", binc.env, binc.env)
	defect("kel-defect-encoding-unrelated", "E_SIGNATURE_ENCODING", "the inception of bob-w whose signature value decodes to 63 bytes (K5)",
		withSigs(binc.env, set(bincSigs[0], "value", S(badEncoding))))
	defect("kel-defect-forged", "E_SIGNATURE", "rotation 1 of alice-w whose first signature is a signature by the same key of another message (K6)",
		withSigs(k.r1.env, g.forged(r1sigs[0], "rotation 1 in a bundle"), r1sigs[1], r1sigs[2]))
	defect("kel-defect-inception-authority-unrelated", "E_KEL_AUTHORITY", "the inception of bob-w signed by mallory-op only (K7)",
		g.signKE(binc.payload, "mallory-op"))
	defect("kel-defect-self-commitment-unrelated", "E_KEL", "an inception (op key mallory-op) committing to its own op key (K7)",
		g.incept("mallory-w self-commitment", "mallory-op", 1, "mallory-op", "mallory-rot-1").env)
	defect("kel-defect-sequence", "E_KEL", "rotation 1 of alice-w with sequence 2 (K9 clause 1)",
		g.signKE(set(r1P, "sequence", canonical.Int(2)), "alice-rot-1", "alice-rot-2", "alice-op-2"))
	defect("kel-defect-threshold-unrelated", "E_KEL_AUTHORITY", "the inception and rotation 1 of bob-w, the rotation signed by bob-rot-1 and bob-op-2 only (K9 clause 2, rule 1)",
		binc.env, g.signKE(g.bob1("bob-w rotation 1", "bob-op-2").payload, "bob-rot-1", "bob-op-2"))
	defect("kel-defect-order-k1-before-k9", "E_SCHEMA", "rotation 1 of alice-w signed by alice-rot-1 and alice-op-2 only (it would fail K9 clause 2), listed before the inception of bob-w with a spec member, which fails K1; K9 starts only after K1–K7 have run for every element",
		g.signKE(r1P, "alice-rot-1", "alice-op-2"), g.signKE(set(binc.payload, "spec", S("warded/0.6")), "bob-op-1"))
	seq2 := g.keyEvent(func() keylog.Event { e := k.r1.ev; e.Sequence = 2; return e }(), "alice-rot-1", "alice-rot-2", "alice-op-2")
	seq3 := g.rotate(seq2, rot{label: "alice-w rotation after sequence 2", op: "alice-op-3", rots: rots(7, 9), signers: sig("alice-rot-4", "alice-op-3")})
	defect("kel-defect-order-k9-array-order", "E_KEL_AUTHORITY", "a rotation with sequence 3 (signed by alice-rot-4 and alice-op-3 only: it fails K9 clause 2) listed before its parent, a rotation 1 with sequence 2 (it fails clause 1); K9 follows array order, not sequence",
		seq3.env, seq2.env)

	// ------------------------------------------------------------------
	// Poisoning (RFC-0002 §9.5, §11)
	// ------------------------------------------------------------------
	takeover := g.rotate(k.inc, rot{label: "alice-w rotation 1 by mallory", op: "mallory-op", m: 1, rots: sig("mallory-rot-1"),
		signers: sig("mallory-op", "mallory-rot-1")})
	add("kel-poison-unauthorized-rotation", "adversarial",
		"RFC-0002 K9, §9.5: a rotation 1 chained to alice-w's inception (correct identity, sequence and prev) naming mallory-op, signed by mallory-op and mallory-rot-1, keys the inception never committed to. INVALID E_KEL_AUTHORITY.",
		inv("NEG-003"), kb(vals(awC, bobC), k.inc, takeover), expInvalid("E_KEL_AUTHORITY"))
	add("kel-poison-dangling-unjudged", "adversarial",
		"RFC-0002 §8, §9.5: the baseline plus rotation 1 of bob-w without bob-w's inception (dangling); bob-w is not judged. VALID; bob-w not reported.",
		inv(), kb(vals(awC, bobC), k.inc, g.bob1("bob-w rotation 1", "bob-op-2")), valid(r0))
	poisonN := keyNonce("alice-w poison")
	poison := g.keyEvent(keylog.Event{Kind: keylog.KindRotation, Identity: aw, Sequence: 1, Prev: fillerID("alice-w poison prev"), Nonce: poisonN,
		Key: g.did("mallory-op"), Next: keylog.Commit(poisonN, 1, g.did("mallory-rot-1"))}, "mallory-op", "mallory-rot-1")
	add("kel-poison-dangling-judged", "adversarial",
		"RFC-0002 §7.1 KS2, §9.5: the baseline plus a rotation naming alice-w whose prev is the event_id of no key event, signed by mallory-op and mallory-rot-1 (dangling, so K9 never examines it). Anyone can withhold or dangle, never forge: INDETERMINATE E_KEL_MISSING, missing [alice-w].",
		inv(), kb(vals(awC, bobC), k.inc, poison), aliceOut("E_KEL_MISSING", r0))
	add("kel-poison-alg-x", "adversarial",
		`RFC-0002 K4: the baseline plus rotation 1 of alice-w with alg "X". The rotation is unusable (alice-w judged as if it were absent: alice-op-1 current). INDETERMINATE E_UNSUPPORTED_ALG, state ACCEPTED.`,
		inv(), pretty(agreement.WithKeyEvents(agreement.Bundle(w, awC, bobC), vals(k.inc.env, k.r1.withAlgX()))), counted("E_UNSUPPORTED_ALG", r0))
	add("kel-poison-reserved-type", "adversarial",
		`RFC-0002 K1, §5.8: the baseline plus an element of the reserved type "warded.key-event.witness" (no signatures). INDETERMINATE E_UNSUPPORTED_KEY_EVENT, state ACCEPTED.`,
		inv(), pretty(agreement.WithKeyEvents(agreement.Bundle(w, awC, bobC), vals(k.inc.env, g.witness()))), counted("E_UNSUPPORTED_KEY_EVENT", r0))
	add("kel-poison-unrelated-identity", "adversarial",
		"RFC-0004 §9.3: the baseline plus the complete key events of bob-w (inception and rotation 1), whom no statement names. VALID; bob-w absent from identities.",
		inv(), kb(vals(awC, bobC), k.inc, binc, g.bob1("bob-w rotation 1", "bob-op-2")), valid(r0))

	// ------------------------------------------------------------------
	// Order of notes (RFC-0004 §8.1): K1, K4, then D–S–C notes.
	// ------------------------------------------------------------------
	bobWD2 := g.dbase("bob-w", "agent-b", "bob-w root notes order")
	bobWD2.Roles = []string{"counterparty"}
	bobWD2.Counterparties = []string{aw}
	bobWL2 := g.link(bobWD2)
	bobWDC := g.dconsent(ww, "bob-w", "counterparty", "agent-b", bobWL2.id)
	malStW := authority.SignStatus(authority.Status{Issuer: aw, IssuedAt: stAt, Active: []string{fillerID("notes order")}}.Value(), g.actors["mallory-op"].sk)
	notes := func(code string) expected {
		return withKeys(expIndet(code, wwID, []string{bobW}), "unchecked", []idReport{g.report(k.inc, -1), noReport(bobW)})
	}
	notesBundle := func(stats []canonical.Value, kes ...canonical.Value) []byte {
		return pretty(agreement.WithKeyEvents(agreement.BundleWith(ww, vals(wwAlice, bobWDC), vals(bobWL2.env), stats), kes))
	}
	r1X := k.r1.withAlgX()
	add("kel-notes-order-k4-s8-c10", "indeterminate",
		`RFC-0004 §8.1, §11: participants alice-w and bob-w; a K4 note (rotation 1 of alice-w with alg "X"), an S8 note (a status of alice-w signed by mallory-op: E_KEY_UNKNOWN) and a C10 note (bob-w's consent given by agent-b under a delegation of bob-w, whose key events are absent: E_KEL_MISSING recorded at D9). INDETERMINATE E_UNSUPPORTED_ALG; missing [bob-w]; key_revocation unchecked.`,
		inv(), notesBundle(vals(malStW), k.inc.env, r1X), notes("E_UNSUPPORTED_ALG"))
	add("kel-notes-order-s8-c10", "indeterminate",
		"RFC-0004 §8.1: kel-notes-order-k4-s8-c10 without the K4 note. INDETERMINATE E_KEY_UNKNOWN: the S8 note comes before the C10 note, although D9 (which recorded E_KEL_MISSING) runs before S8.",
		inv(), notesBundle(vals(malStW), k.inc.env), notes("E_KEY_UNKNOWN"))
	add("kel-notes-order-c10", "indeterminate",
		"RFC-0004 §8.1: kel-notes-order-k4-s8-c10 without the K4 and S8 notes. INDETERMINATE E_KEL_MISSING (C10).",
		inv(), notesBundle(vals(), k.inc.env), notes("E_KEL_MISSING"))
	add("kel-notes-order-k1-k4-s8-c10", "indeterminate",
		`RFC-0004 §8.1, RFC-0002 §6.1: kel-notes-order-k4-s8-c10 with an element of the reserved type "warded.key-event.witness" added after the alg "X" rotation. INDETERMINATE E_UNSUPPORTED_KEY_EVENT (K1 notes first).`,
		inv(), notesBundle(vals(malStW), k.inc.env, r1X, g.witness()), notes("E_UNSUPPORTED_KEY_EVENT"))

	// ------------------------------------------------------------------
	// Limits (RFC-0004 §7, RFC-0006 §2)
	// ------------------------------------------------------------------
	long := g.longChain(256)
	add("kel-limit-256-key-events", "valid",
		"RFC-0004 §7: key_events with 256 elements (the maximum): alice-w's inception and 255 rotations, each keeping alice-op-1. VALID; report sequence 255.",
		inv(), kb(vals(awC, bobC), long[:256]...), valid(one(g.report(long[255], -1))))
	add("kel-limit-257-key-events", "invalid",
		"RFC-0004 §7, B2: key_events with 257 elements (E_SCHEMA).",
		inv(), kb(vals(awC, bobC), long...), expInvalid("E_SCHEMA"))
	notArray := agreement.Bundle(w, awC, bobC)
	notArray.Set("key_events", canonical.Object(canonical.M("events", canonical.Array(k.inc.env))))
	add("kel-limit-key-events-not-array", "invalid",
		"RFC-0004 §7, B2: key_events is an object holding the inception, not an array (E_SCHEMA).",
		inv(), pretty(notArray), expInvalid("E_SCHEMA"))
	nullKE := agreement.Bundle(w, awC, bobC)
	nullKE.Set("key_events", canonical.Null())
	add("kel-limit-key-events-null", "invalid",
		"RFC-0004 §7, B2: key_events is null (absent is [], null is not) (E_SCHEMA).",
		inv(), pretty(nullKE), expInvalid("E_SCHEMA"))
	add("kel-limit-deepest-bundle", "valid",
		"RFC-0004 §7, RFC-0006 §2: the deepest legal warded/0.7 bundle, depth 6 through key_events (bundle, key_events, envelope, payload, next, digests): alice-w's inception and rotation 1, her consent signed by alice-op-2. VALID; key_basis [].",
		inv(), kb(vals(awBy("alice-op-2"), bobC), k.inc, k.r1), valid(one(g.report(k.r1, -1))))

	// ------------------------------------------------------------------
	// Added after the first M2b review; appended so that no earlier
	// vector is renumbered.
	// ------------------------------------------------------------------
	add("kel-fork-branch-withheld-revokes", "adversarial",
		"RFC-0002 §7.4, §9.3, RFC-0003 §8 RevokedSet: the bundle of kel-fork-status-own-key (VALID) with the fork branch, the rotation 1 naming alice-op-4, withheld. alice-op-2 is then the current key: the status it signed is judged ok(current), and its revoked list counts for every delegation of alice-w, including the one alice-op-1 signed. Withholding a key event turns VALID into INVALID E_REVOKED.",
		inv(), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-1"), stBy(revokeP, "alice-op-2")), k.inc, k.r1), expInvalid("E_REVOKED"))
	add("kel-fork-op-key-kept", "valid",
		"RFC-0002 §5.3, §7.1 KS4: a fork at sequence 1 whose first branch is the rotation 1 keeping alice-op-1 as its op key (signed by alice-rot-1, alice-rot-2 and alice-op-1) and whose other branch is the rotation 1 naming alice-op-4; the consent signed by alice-op-1. KS4 applies only if every event whose key is alice-op-1 is at or after the fork, and the inception is not: VALID, key_basis [{alice-w, alice-op-1, superseded}], report fork 1, tip the inception.",
		inv(), kb(vals(awC, bobC), k.inc, k.r1k, k.r1b), valid(rFork, sup))
	pk0 := g.dbase("alice-w", "agent-a", "alice-w root of three links")
	pk0.Delegate = 2
	pk1 := g.dbase("agent-a", "alice-op-1", "agent-a link to alice-op-1")
	pk1.Delegate = 1
	pkCh := g.chain(pk0, pk1, g.dbase("alice-op-1", "agent-b", "alice-op-1 link to agent-b"))
	pkSts := vals(g.status("alice-w", stAt, []string{pkCh[0].id}, nil), g.status("agent-a", stAt, []string{pkCh[1].id}, nil),
		g.status("alice-op-1", stAt, []string{pkCh[2].id}, nil))
	add("kel-party-key-middle-link", "adversarial",
		"RFC-0004 C14a, RFC-0003 §7.7, §10.2: a three-link chain alice-w -> agent-a (delegate 2) -> alice-op-1 (delegate 1) -> agent-b, agent-b signing alice-w's consent, each link with a fresh status of its issuer. Only the audience of the middle link, alice-op-1, is an op key of the participant alice-w; C14a checks the audience of every link. INDETERMINATE E_PARTY_KEY, missing [alice-w].",
		inv(), kbw(vals(g.dconsent(w, "alice-w", "resource-owner", "agent-b", pkCh[2].id), bobC), envs(pkCh), pkSts, k.inc),
		aliceOut("E_PARTY_KEY", r0))
	cr := g.dbase("alice-w", "agent-a", "alice-w root of two links, declared key")
	cr.Delegate = 1
	crCh := g.chain(cr, g.dbase("agent-a", "agent-b", "agent-a leaf below a declared root"))
	add("kel-delegation-compromised-root-of-two", "indeterminate",
		"RFC-0004 D9, C10: after hard rotation 1 declaring alice-op-1, a two-link chain alice-w -> agent-a (delegate 1) -> agent-b, agent-b signing alice-w's consent; the root is signed by alice-op-1 and the leaf, issued by agent-a, is usable; fresh statuses of alice-w (signed by alice-op-2) and of agent-a. D9 records E_KEY_COMPROMISED on the root, and C10 notes it when the chain, resolved from the leaf, reaches the root. INDETERMINATE E_KEY_COMPROMISED, missing [alice-w], authority [].",
		inv(), kbw(vals(g.dconsent(w, "alice-w", "resource-owner", "agent-b", crCh[1].id), bobC), envs(crCh),
			vals(stBy(stP(stAt, []string{crCh[0].id}, nil), "alice-op-2"), g.status("agent-a", stAt, []string{crCh[1].id}, nil)), k.inc, k.r1h),
		aliceOut("E_KEY_COMPROMISED", rH))
	b1w := g.bob1("bob-w rotation 1", "bob-op-2")
	add("kel-key-basis-order", "valid",
		"RFC-0002 §7.5, RFC-0004 §9.3: participants alice-w and bob-w; alice-w has soft rotations 1 and 2 (op key alice-op-3), bob-w soft rotation 1 (bob-op-2). alice-w's consent is given by agent-a under the root of kel-all-warded-delegated re-signed by alice-op-2, with its fresh status signed by alice-op-1; bob-w's consent is signed by bob-op-1. Three ok(superseded) judgements, made in the order (alice-w, alice-op-2) at D9, (alice-w, alice-op-1) at S8 and (bob-w, bob-op-1) at C9a; key_basis lists them sorted by actor, then key: bob-w's entry first (its identifier sorts first), then alice-w's alice-op-1 and alice-op-2. VALID; key_revocation unchecked; two reports sorted by identifier.",
		inv(), wwKB(vals(wwAliceD, wwBob), vals(authority.SignDelegation(wwD.Value(), g.actors["alice-op-2"].sk)), vals(wwSt), k.inc, k.r1, k.r2, binc, b1w),
		withAuth(withKeys(expValid(wwID, "WITHIN_VALIDITY"), "unchecked", []idReport{g.report(k.r2, -1), g.report(b1w, -1)},
			g.basis("alice-w", "alice-op-2", "superseded"), g.basis("alice-w", "alice-op-1", "superseded"), g.basis("bob-w", "bob-op-1", "superseded")),
			"fresh", wwEntry))
	bobWSt := authority.SignStatus(authority.Status{Issuer: bobW, IssuedAt: stAt, Revoked: []string{dID}}.Value(), g.actors["bob-op-1"].sk)
	add("kel-status-issuer-key-events-missing", "indeterminate",
		"RFC-0004 S8, RFC-0002 §7.1 KS1, §7.3: kel-delegation plus a status issued by bob-w, a did:warded that is not a participant and whose key events are absent, signed by bob-op-1 and listing the link in revoked. KeyState gives E_KEL_MISSING and InChain fails (bob-w has no resolved inception), so S8 notes E_KEL_MISSING and the status revokes nothing (a status revokes only delegations of its own issuer in any case). INDETERMINATE E_KEL_MISSING, the consent counted, state ACCEPTED; identities also reports bob-w with tip, sequence, terminal and fork null.",
		inv(), kbw(vals(awD, bobC), vals(d1), vals(stBy(freshP, "alice-op-1"), bobWSt), k.inc),
		withAuth(counted("E_KEL_MISSING", []idReport{g.report(k.inc, -1), noReport(bobW)}), "fresh", entry))

	// Promotion of a rotation key, rejected by K9 clause 3 (RFC-0002 §5.7;
	// ADR-0009, confirmation 11): the identity of keys/promotion as a
	// participant.
	p := g.promotion()
	pDID := p.inc.x()
	pa := g.twoParty()
	pa.Nonce = nonce("two-party alice-w promotion")
	pa.Participants = []agreement.Participant{{Actor: pDID, Role: "resource-owner"}, {Actor: g.did("bob"), Role: "counterparty"}}
	pw := pa.Value()
	pC := agreement.Sign(agreement.NewConsent(pw, pDID, "resource-owner", g.actors["alice-w"].signedAt).Value(), g.actors["alice-op-1"].sk)
	pkb := func(kes ...kev) []byte {
		return pretty(agreement.WithKeyEvents(agreement.Bundle(pw, pC, g.consent(pw, "bob", "counterparty")), kenvs(kes...)))
	}
	add("kel-promotion", "invalid",
		"RFC-0002 §5.7 (no promotion), K9 clause 3, RFC-0004 §8.4, ADR-0009 confirmation 11: participants the identity of keys/promotion (inception op key alice-op-1; its rotation 2 names as op key alice-rot-2, a rotation key that the inception committed) as resource-owner and bob; the identity's consent signed by alice-op-1; key_events the three key events of keys/promotion. K9 rejects the promotion: INVALID E_KEL.",
		inv(), pkb(p.inc, p.r1, p.r2), expInvalid("E_KEL"))
	add("kel-promotion-thief-fork", "adversarial",
		"RFC-0002 §5.7, K9, ADR-0009 confirmation 11: kel-promotion with key_events the four key events of keys/promotion-thief-fork, in its order: the thief's rotation 1 (signed by alice-rot-2 and mallory-op, declaring alice-op-1), authorized on its own, before rotation 2, the promotion. INVALID E_KEL: a chain in which alice-rot-2 is both an op key and a rotation key of an earlier state is rejected, so a thief of that op key cannot repudiate the genuine consent signed by alice-op-1.",
		inv(), pkb(p.inc, p.r1, p.thief, p.r2), expInvalid("E_KEL"))

	// Adding an authentic key event changes what a status revokes
	// (RFC-0002 §9.3; ADR-0009, confirmation 12).
	r2SealSt := g.rotate(k.r1h, rot{label: "alice-w rotation 2 sealing the revoking status", op: "alice-op-3", rots: rots(7, 9),
		seals: []string{keylog.Seal(authority.TagRevocationStatus, revokeP)}, signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	add("kel-added-rotation-revokes", "adversarial",
		"RFC-0002 §7.4, §9.3, RFC-0003 §8 RevokedSet, ADR-0009 confirmation 12: the bundle of kel-revoking-status-own-key (VALID) with an authentic rotation 2 of alice-w added (signed by alice-rot-4, alice-rot-5 and alice-op-3) that seals the status signed by alice-op-1. That status is now judged ok(sealed), and its revoked list counts for every delegation of alice-w, including the one alice-op-2 signed: adding a key event turns VALID into INVALID E_REVOKED, and withholding it turns the result back.",
		inv(), kbw(vals(awD, bobC), vals(dBy("alice-op-2")), vals(stBy(freshP, "alice-op-2"), stBy(revokeP, "alice-op-1")), k.inc, k.r1h, r2SealSt),
		expInvalid("E_REVOKED"))
	return vs
}

// withAlgX returns the envelope of k with the alg of its first signature
// replaced by "X" (RFC-0002 K4).
func (k kev) withAlgX() canonical.Value { return set(k.env, "signatures.0.alg", S("X")) }

// witness is an element of the reserved key event type
// "warded.key-event.witness" (RFC-0002 §5.8): otherwise arbitrary
// members and no signatures member.
func (g *gen) witness() canonical.Value {
	return canonical.Object(canonical.M("payload", canonical.Object(
		canonical.M("type", S("warded.key-event.witness")),
		canonical.M("identity", S(g.did("alice-w"))),
		canonical.M("checkpoint", S(fillerID("witness checkpoint"))),
		canonical.M("anything", canonical.Array(canonical.Int(1), canonical.Bool(true))))))
}
