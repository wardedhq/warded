// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"crypto/ed25519"
	"fmt"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// strs is an array of strings.
func strs(list ...string) canonical.Value {
	out := make([]canonical.Value, len(list))
	for i, s := range list {
		out[i] = S(s)
	}
	return canonical.Array(out...)
}

// m5AgreementVectors returns the M5 agreement vectors (testvectors/README.md,
// "Required coverage for M5", kinds in agreement bundles): a resource
// delegation is a delegation like any other in an agreement bundle (D1),
// never makes a consent count (C13) and never mixes with consent links in
// a chain (C12). Unless stated otherwise each vector is the M2 baseline
// (Alice's consent given by agent-a under one fresh root, Bob's
// self-signed) plus one element. Expected results are written by hand.
func (g *gen) m5AgreementVectors() []agrVector {
	var vs []agrVector
	addAt := func(name, category, at, desc string, inv []string, bundle []byte, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, invariants: inv, at: at, bundle: bundle, exp: exp})
	}
	add := func(name, category, desc string, inv []string, bundle []byte, exp expected) {
		addAt(name, category, verifyAt, desc, inv, bundle, exp)
	}
	inv := func(ids ...string) []string { return ids }

	alice, agentA, bob := g.did("alice"), g.did("agent-a"), g.did("bob")
	tp := g.twoParty().Value()
	tpID := agreement.VersionID(tp)
	root := g.link(g.dbase("alice", "agent-a", "root"))
	aliceSt := g.status("alice", stAt, []string{root.id}, nil)
	aliceD := g.dconsent(tp, "alice", "resource-owner", "agent-a", root.id)
	bobC := g.consent(tp, "bob", "counterparty")
	validFresh := withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh",
		authEntry{Participant: alice, Signer: agentA, Chain: []string{root.id}, StatusTimes: times(stAt)})
	// with is the M2 baseline with extra delegations and statuses after
	// its own.
	with := func(dels, sts []canonical.Value) []byte {
		return bw(tp, vals(aliceD, bobC), append(vals(root.env), dels...), append(vals(aliceSt), sts...))
	}

	// rdD is a resource delegation from alice to agent-b with the M5
	// baseline caveats, valid and unused.
	rdD := g.rdel("alice", "agent-b", "unused in agreement bundle")
	rd := g.link(rdD)
	add("kind-unused-resource-delegation", "valid",
		"RFC-0003 §4.1, RFC-0004 D1–D9: the M2 baseline plus an unused, valid resource delegation from alice to agent-b (actions [msg.read, msg.send], servers [server-g], resources [R1, R2]) and an alice status listing it as active. VALID with the same authority as without them.",
		inv(), with(vals(rd.env), vals(g.status("alice", stAt, []string{rd.id}, nil))), validFresh)

	rdP := rdD.Value()
	schema := func(name, what string, p canonical.Value) {
		add(name, "invalid", "RFC-0003 §4.1, RFC-0004 D1: the M2 baseline plus an unused delegation from alice to agent-b that "+what+" (E_SCHEMA).",
			inv(), with(vals(authority.SignDelegation(p, g.actors["alice"].sk)), nil), expInvalid("E_SCHEMA"))
	}
	schema("kind-schema-servers-without-resources", "has servers but no resources", del(rdP, "resources"))
	schema("kind-schema-resources-without-servers", "has resources but no servers (and no roles)", del(rdP, "servers"))
	schema("kind-schema-resource-with-roles", "is a resource delegation with roles [resource-owner]", set(rdP, "roles", strs("resource-owner")))
	schema("kind-schema-resource-with-commitments", `is a resource delegation with commitments "none"`, set(rdP, "commitments", S("none")))
	schema("kind-schema-resource-action-agreement-consent", `is a resource delegation with actions ["agreement.consent"]`, set(rdP, "actions", strs(authority.ActionConsent)))
	schema("kind-schema-resource-action-agreement", `is a resource delegation with actions ["agreement"]`, set(rdP, "actions", strs("agreement")))
	schema("kind-schema-agreements-without-counterparties", "is a resource delegation with agreements but no counterparties", set(rdP, "agreements", strs(tpID)))
	schema("kind-schema-counterparties-without-agreements", "is a resource delegation with counterparties [bob] but no agreements", set(rdP, "counterparties", strs(bob)))
	schema("kind-schema-two-counterparties", "is a resource delegation with agreements [V] and two counterparties [bob, charlie]",
		set(set(rdP, "agreements", strs(tpID)), "counterparties", strs(bob, g.did("charlie"))))
	schema("kind-schema-consent-without-roles", "is a consent delegation (no servers, counterparties [bob]) without roles", del(g.dbase("alice", "agent-b", "consent without roles").Value(), "roles"))
	schema("kind-schema-servers-empty", "has servers []", set(rdP, "servers", canonical.Array()))
	schema("kind-schema-resources-empty", "has resources []", set(rdP, "resources", canonical.Array()))
	nine := []string{g.did("server-g"), g.did("server-h"), alice, bob, g.did("charlie"), g.did("dave"), g.did("mallory"), g.did("agent-c"), g.did("bob-w")}
	schema("kind-schema-servers-9", "has 9 servers", set(rdP, "servers", strs(nine...)))
	res := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("wa:120255501%02d@s.whatsapp.net", i)
		}
		return out
	}
	schema("kind-schema-resources-65", "has 65 resources", set(rdP, "resources", strs(res(65)...)))
	schema("kind-schema-server-duplicate", "lists server-g twice", set(rdP, "servers", strs(g.did("server-g"), g.did("server-g"))))
	schema("kind-schema-resource-duplicate", "lists R1 twice", set(rdP, "resources", strs(resR1, resR1)))
	for _, b := range badResources() {
		schema("kind-schema-resource-"+b.name, "lists the resource "+b.what, set(rdP, "resources", strs(b.value)))
	}
	pub := g.actors["server-g"].sk.Public().(ed25519.PublicKey)
	badServer := didFromBytes(append([]byte{0xec, 0x01}, pub...))
	schema("kind-schema-server-syntax", fmt.Sprintf("lists the server %s, a did:key whose decoded bytes start with 0xEC 0x01 (RFC-0002 §3.1 rule 3)", badServer), set(rdP, "servers", strs(badServer)))

	accepted := func(name, what string, mod func(*authority.Delegation)) {
		d := g.rdel("alice", "agent-b", name)
		mod(&d)
		add(name, "valid", "RFC-0003 §4.1, RFC-0004 D1: the M2 baseline plus an unused resource delegation from alice to agent-b with "+what+". VALID, the baseline result.",
			inv(), with(vals(g.link(d).env), nil), validFresh)
	}
	accepted("kind-servers-8-resources-64", "8 servers and 64 resources (the maximums)", func(d *authority.Delegation) {
		d.Servers, d.Resources = nine[:8], res(64)
	})
	accepted("kind-server-did-warded", "the server bob-w (a did:warded, checked for syntax only)", func(d *authority.Delegation) { d.Servers = []string{g.did("bob-w")} })
	rejected := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	accepted("kind-server-key-rejected", fmt.Sprintf("the server %s, a did:key in the RFC-0006 §6.5 list (servers are checked for syntax only)", rejected),
		func(d *authority.Delegation) { d.Servers = []string{rejected} })
	v86401 := g.rdel("alice", "agent-b", "check none 86401")
	v86401.Check, v86401.MaxAge, v86401.NotAfter = authority.CheckNone, 0, "2026-12-11T09:00:01Z"
	add("kind-validity-86401", "invalid",
		"RFC-0004 D3: the M2 baseline plus an unused resource delegation with check=none and a window of 86401 s. D3 applies to both kinds: E_VALIDITY.",
		inv(), with(vals(g.link(v86401).env), nil), expInvalid("E_VALIDITY"))

	rl := func() link {
		d := g.rdel("alice", "agent-a", "consent under resource")
		d.NotBefore, d.NotAfter = dNB, dNA
		return g.link(d)
	}()
	add("kind-c13-resource-leaf", "adversarial",
		"RFC-0003 C13, §7.8: Alice's consent is signed by agent-a under a one-link resource delegation from alice (the leaf has servers [server-g]), listed as active. A resource delegation never makes a consent count: E_SCOPE.",
		inv("NEG-005"), bw(tp, vals(g.dconsent(tp, "alice", "resource-owner", "agent-a", rl.id), bobC), vals(rl.env), vals(g.status("alice", stAt, []string{rl.id}, nil))),
		expInvalid("E_SCOPE"))
	mix := func(name, desc string, rootRes bool) {
		var r, l authority.Delegation
		if rootRes {
			r, l = g.rdel("alice", "agent-b", name+" root"), g.dbase("agent-b", "agent-a", name+" leaf")
			r.NotBefore, r.NotAfter = dNB, dNA
		} else {
			r, l = g.dbase("alice", "agent-b", name+" root"), g.rdel("agent-b", "agent-a", name+" leaf")
			l.NotBefore, l.NotAfter = dNB, dNA
		}
		r.Delegate = 1
		ls := g.chain(r, l)
		add(name, "adversarial", desc, inv("NEG-005"),
			bw(tp, vals(g.dconsent(tp, "alice", "resource-owner", "agent-a", ls[1].id), bobC), envs(ls),
				vals(g.status("alice", stAt, []string{ls[0].id}, nil), g.status("agent-b", stAt, []string{ls[1].id}, nil))),
			expInvalid("E_AMPLIFICATION"))
	}
	mix("kind-c12-consent-leaf-under-resource-root",
		"RFC-0003 C12, §7.8: Alice's consent is signed by agent-a under a consent leaf (agent-b -> agent-a, actions [agreement.consent]) whose parent is a resource root (alice -> agent-b, delegate 1). The kind of a chain is fixed by its root: E_AMPLIFICATION.", true)
	mix("kind-c12-resource-leaf-under-consent-root",
		"RFC-0003 C12, §7.8: Alice's consent is signed by agent-a under a resource leaf (agent-b -> agent-a) whose parent is a consent root (alice -> agent-b, delegate 1). E_AMPLIFICATION (C12 runs before C13).", false)

	sh := g.shared()
	cC := g.dconsent(tp, "alice", "resource-owner", "agent-a", sh.con.id)
	addAt("kind-single-revoke-without", "valid", rqAt,
		fmt.Sprintf("RFC-0003 §8, ADR-0010 MD3 (the single revoke, baseline): the reference two-party agreement with Alice's consent signed by agent-a under alice's consent delegation of agent-a (%s, window 2026-12-10 to 2026-12-11, check=status, max_age 3600), listed as active by an alice status issued at 2026-12-10T09:00:00Z, verified at 2026-12-10T09:03:00Z. VALID, one authority entry. The request vector valid-send is the resource side of the same scenario.", sh.con.id),
		inv("NEG-010"), bw(tp, vals(cC, bobC), vals(sh.con.env), vals(sh.conSt)),
		withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh", authEntry{Participant: alice, Signer: agentA, Chain: []string{sh.con.id}, StatusTimes: times(rqNB)}))
	addAt("kind-single-revoke", "adversarial", rqAt,
		fmt.Sprintf("RFC-0003 §8, ADR-0010 MD3 (the single revoke, MVP steps 12–13): kind-single-revoke-without plus the shared status, one alice status issued at %s revoking both agent-a's consent delegation and agent-a's resource delegation (%s). E_REVOKED; the request vector single-revoke uses the same status.", sh.revokeBothAt, sh.res.id),
		inv("NEG-010"), bw(tp, vals(cC, bobC), vals(sh.con.env), vals(sh.conSt, sh.revokeBoth)), expInvalid("E_REVOKED"))
	return vs
}

// m5NegotiationVectors returns the M5 negotiation vector: an embedded
// bundle carrying an unused resource delegation (testvectors/README.md,
// "Required coverage for M5", negotiations).
func (g *gen) m5NegotiationVectors() []negVector {
	a1 := g.agr001().Value()
	v1 := agreement.VersionID(a1)
	a2 := g.agr002(v1).Value()
	v2 := agreement.VersionID(a2)
	s := g.scenario(g.mvpGenesis(v1).Value())
	ev := s.mvpEvents(v2)
	rdD := g.rdel("alice", "agent-a", "unused in negotiation")
	rdD.NotBefore, rdD.NotAfter = dNB, dNA
	rd := g.link(rdD)
	b2 := agreement.BundleWith(a2, g.allConsents(a2), vals(rd.env), vals(g.status("alice", stAt, []string{rd.id}, nil)))
	abc := []string{"alice", "bob", "charlie"}
	cand := g.cand(candSpec{v: v2, props: []nev{ev[2]}, participants: abc, status: accepted, result: rp(expValid(v2, "WITHIN_VALIDITY"))})
	return []negVector{{
		name:     "embedded-resource-delegation-unused",
		desc:     "RFC-0005 O4, RFC-0004 D1–D9, RFC-0003 §4.1: the MVP (mvp-resolved-self-signed) whose embedded bundle of V2 also carries an unused resource delegation from alice to agent-a (servers [server-g], resources [R1, R2]) and an alice status listing it as active. VALID, RESOLVED; the candidate's result equals the standalone result of that bundle (VALID, no authority entry).",
		category: "valid",
		at:       verifyAt,
		bundle:   s.bytes(ev, vals(b2)),
		exp:      s.expect("", outcome{state: stResolved, members: abc, heads: []nev{ev[4]}, cands: []candExp{cand}}),
	}}
}
