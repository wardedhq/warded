// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// ----------------------------------------------------------------------
// did:warded owners held by a gateway (M5.1)
// ----------------------------------------------------------------------

// gatewayOwners adds the request vectors that pin the shapes a gateway
// produces for a did:warded owner it holds (testvectors/README.md,
// "Required coverage for M5", did:warded owners held by a gateway): a
// rotation that keeps the op key, and the seals of a hard rotation. They
// were added under warded/0.7 with no rule change, after the permutation
// twins so that no earlier vector is renumbered. Each uses the root of
// warded-owner (a resource delegation from alice-w to agent-a, signed by
// alice-op-1) and the request naming it. Expected results are written by
// hand from RFC-0002 §7.1 and §7.4 and RFC-0003 §8.
func (r *reqBuilder) gatewayOwners() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	k := g.alice()
	aw := g.did("alice-w")
	rootD := g.rdel("alice-w", "agent-a", "alice-w owner")
	root := g.link(rootD) // signed by alice-op-1
	q := r.leafReq(root.id)
	// statusBy is a status of alice-w issued at iat, signed by key.
	statusBy := func(iat string, active, revoked []string, key string) canonical.Value {
		return authority.SignStatus(authority.Status{Issuer: aw, IssuedAt: iat, Active: active, Revoked: revoked}.Value(), g.actors[key].sk)
	}
	revokeAt := t10("09:01:00")
	bundle := func(sts []canonical.Value, kes ...kev) []byte {
		s := r.with(q)
		s.dels, s.stats, s.kes = vals(root.env), sts, kenvs(kes...)
		return s.bytes()
	}
	counted := reqOf(q.Value(), argsVerified).owned(aw, resR1, resR2).counted("fresh", []string{root.id}, times(rqNB))

	r.add("warded-owner-keep-key-rotation", "valid",
		"RFC-0002 §5.3, §7.1 KS6 (did:warded owners held by a gateway; the request twin of the agreement vector kel-rotation-keeps-op-key): warded-owner, whose root and status (listing the root as active) are both signed by alice-op-1, plus alice-w's rotation 1 that keeps alice-op-1 as its op key (signed by alice-rot-1, alice-rot-2 and alice-op-1; the rotation of the keys vector rotation-keeps-op-key). alice-op-1 is still the current key: VALID; key_revocation unchecked; key_basis [] (ok(current) is not listed); report sequence 1, compromised [].",
		inv("NEG-010"), bundle(vals(statusBy(rqNB, []string{root.id}, nil, "alice-op-1")), k.inc, k.r1k),
		counted.keys("unchecked", []idReport{g.report(k.r1k, -1)}))

	// Rotation 2 after the soft rotation 1 to alice-op-2: it names
	// alice-op-3 and declares both earlier op keys, as a gateway's hard
	// rotation declares every op key of its ancestors not yet declared.
	// s1 is alice-w's status, signed by alice-op-2, revoking the root.
	s1 := statusBy(revokeAt, nil, []string{root.id}, "alice-op-2")
	s1P, _ := s1.Get("payload")
	sealRoot := keylog.Seal(authority.TagDelegation, rootD.Value())
	sealS1 := keylog.Seal(authority.TagRevocationStatus, s1P)
	hard2 := func(label string, seals ...string) kev {
		return g.rotate(k.r1, rot{label: label, op: "alice-op-3", rots: names("alice-rot-", 7, 9),
			compromised: []string{"alice-op-1", "alice-op-2"}, seals: seals, signers: []string{"alice-rot-4", "alice-rot-5", "alice-op-3"}})
	}
	renewed := statusBy(rqNB, []string{root.id}, nil, "alice-op-3")
	both := hard2("alice-w hard rotation 2 sealing the request root and its revoking status", sealRoot, sealS1)
	r.add("warded-owner-revoking-status-sealed", "invalid",
		"RFC-0003 §8 RevokedSet, RFC-0002 §7.1 KS5, §7.4, RFC-0007 C14 (did:warded owners held by a gateway; the request twin of the agreement vector kel-revoking-status-sealed): the root of warded-owner is signed by alice-op-1; alice-w's soft rotation 1 names alice-op-2; a status S1 signed by alice-op-2 (issued at 09:01:00Z) lists the root in revoked; hard rotation 2 names alice-op-3, declares alice-op-1 and alice-op-2 compromised and lists the seals of the root and of S1; a status signed by alice-op-3 lists the root as active. The root is judged ok(sealed) at D9 and S1 ok(sealed) at S8, so the revoked list of S1 counts in full: INVALID E_REVOKED.",
		inv("NEG-010"), bundle(vals(renewed, s1), k.inc, k.r1, both), expReqInvalid("E_REVOKED"))

	rootOnly := hard2("alice-w hard rotation 2 sealing the request root", sealRoot)
	r.add("warded-owner-revoking-status-unsealed", "adversarial",
		"RFC-0003 §8 RevokedSet, RFC-0002 §7.1 KS5, §7.4 (did:warded owners held by a gateway): warded-owner-revoking-status-sealed with hard rotation 2 listing only the seal of the root. The root counts (ok(sealed) at D9). S1 is not judged ok (alice-op-2 is declared and S1 is not sealed), but alice-op-2 is in alice-w's chain, so S8 adds no note and the revoked list of S1 counts only for the delegations that alice-op-2 signed, not for the root, signed by alice-op-1: the revocation stops applying for whoever holds the new key events. VALID; key_basis [{alice-w, alice-op-1, sealed}]; report sequence 2, compromised [alice-op-1, alice-op-2]. After a hard rotation the owner seals, or re-signs with a key that counts, every status of a declared key that revokes a delegation signed by another key (RFC-0002 §7.4).",
		inv("NEG-010"), bundle(vals(renewed, s1), k.inc, k.r1, rootOnly),
		counted.keys("unchecked", []idReport{g.report(rootOnly, -1, "alice-op-1", "alice-op-2")}, g.basis("alice-w", "alice-op-1", "sealed")))

	// Hard rotation 1 of warded-owner-compromised-sealed: it names
	// alice-op-2, declares alice-op-1 and seals the root.
	hard1 := g.rotate(k.inc, rot{label: "alice-w hard rotation 1 sealing the request root", op: "alice-op-2", rots: names("alice-rot-", 4, 6),
		compromised: []string{"alice-op-1"}, seals: []string{sealRoot}, signers: []string{"alice-rot-1", "alice-rot-2", "alice-op-2"}})
	r.add("warded-owner-declared-status-own-leaf", "invalid",
		"RFC-0003 §8 RevokedSet, RFC-0002 §7.4, RFC-0007 C14 (did:warded owners held by a gateway; the request twin of the agreement vector kel-declared-key-revokes-own): warded-owner-compromised-sealed (hard rotation 1 names alice-op-2, declares alice-op-1 and lists the seal of the root, signed by alice-op-1; a status signed by alice-op-2 lists the root as active) plus an unsealed status signed by alice-op-1 (issued at 09:01:00Z) that lists the root in revoked. The root is judged ok(sealed) at D9; that status is not judged ok, but alice-op-1 is in alice-w's chain and signed the root, so its revoked list counts for the root. A declared key still revokes what it signed: INVALID E_REVOKED.",
		inv("NEG-010"), bundle(vals(statusBy(rqNB, []string{root.id}, nil, "alice-op-2"), statusBy(revokeAt, nil, []string{root.id}, "alice-op-1")), k.inc, hard1),
		expReqInvalid("E_REVOKED"))
}
