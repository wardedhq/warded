// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
)

// t10 is a time of 2026-12-10 (hh:mm:ss).
func t10(hms string) string { return "2026-12-10T" + hms + "Z" }

// ----------------------------------------------------------------------
// Revocation and the single revoke (C14)
// ----------------------------------------------------------------------

func (r *reqBuilder) revocationRules() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	revokeLeaf := g.status("alice", t10("09:01:00"), nil, []string{r.sh.res.id})
	s := r.base
	s.stats = vals(revokeLeaf, r.sh.resSt)
	r.add("revoked-leaf-revoking-first", "adversarial",
		"RFC-0007 C14, RFC-0003 §8: alice's status issued at 09:01:00Z lists the leaf in revoked; it comes before the status (09:00:00Z) that lists the leaf as active. E_REVOKED.",
		inv("NEG-010"), s.bytes(), expReqInvalid("E_REVOKED"))
	s.stats = vals(r.sh.resSt, revokeLeaf)
	r.add("revoked-leaf-revoking-last", "adversarial",
		"RFC-0007 C14, RFC-0003 §8: as revoked-leaf-revoking-first with the revoking status after the status that lists the leaf as active. E_REVOKED (statuses are not ordered).",
		inv("NEG-010"), s.bytes(), expReqInvalid("E_REVOKED"))
	s.stats = vals(r.sh.resSt, g.status("bob", t10("09:01:00"), nil, []string{r.sh.res.id}))
	r.add("revoked-by-bob-no-effect", "adversarial",
		"RFC-0003 §8 RevokedSet: a status of bob lists the leaf, issued by alice, in revoked. Only the issuer of a link revokes it: no effect. VALID, the baseline result.",
		inv("NEG-010"), s.bytes(), r.baseValid)

	ls, sts := r.chain2("two-link", nil, nil)
	q := r.leafReq(ls[1].id)
	two := r.with(q)
	two.dels = envs(ls)
	two.stats = append(append([]canonical.Value{}, sts...), g.status("alice", t10("09:01:00"), nil, []string{ls[0].id}))
	r.add("revoked-root-two-link", "adversarial",
		"RFC-0007 C14: the chain of valid-two-link with a status of alice (09:01:00Z) listing the root in revoked. E_REVOKED.",
		inv("NEG-010"), two.bytes(), expReqInvalid("E_REVOKED"))
	two.stats = append(append([]canonical.Value{}, sts...), g.status("agent-b", t10("09:01:00"), nil, []string{ls[1].id}))
	r.add("revoked-leaf-by-agent-b", "adversarial",
		"RFC-0007 C14: the chain of valid-two-link with a status of agent-b (09:01:00Z) listing the leaf, which agent-b issued, in revoked. E_REVOKED.",
		inv("NEG-010"), two.bytes(), expReqInvalid("E_REVOKED"))

	s = r.base
	s.stats = vals(r.sh.resSt, g.status("alice", t10("09:30:00"), nil, []string{r.sh.res.id}))
	r.add("revoked-retroactive", "adversarial",
		"RFC-0007 C14, §12.4, RFC-0003 §8: alice's revoking status is issued at 09:30:00Z, after the request's issued_at (09:02:00Z) and after the verification time (09:03:00Z). Revocation does not depend on time: E_REVOKED.",
		inv("NEG-010"), s.bytes(), expReqInvalid("E_REVOKED"))
	s.stats = vals(g.status("alice", t10("09:01:00"), []string{r.sh.con.id}, nil))
	r.add("revocation-omission-attack", "adversarial",
		"RFC-0003 §9 (the M2 R1 attack), RFC-0007 QT: the bundle holds only a later alice status (09:01:00Z) that lists her consent delegation as active and omits the leaf from both lists; the baseline status, which lists the leaf as active, is withheld, and no status revokes it. The leaf is in no fresh active list: INDETERMINATE E_REVOCATION_STALE, owner and resources set, authority null.",
		inv("NEG-010"), s.bytes(), reqOf(r.p, argsVerified).owned(r.alice, resR1, resR2).indet("E_REVOCATION_STALE"))
	s.stats = vals(r.sh.resSt, r.sh.revokeBoth)
	r.add("single-revoke", "adversarial",
		fmt.Sprintf("RFC-0003 §8, ADR-0010 MD3 (the single revoke, MVP steps 12–13): the baseline plus the shared status, one alice status issued at %s revoking both agent-a's consent delegation (%s) and agent-a's resource delegation (%s, the leaf). E_REVOKED. Without the shared status, this bundle is the bundle of valid-send (VALID); the agreement vectors kind-single-revoke and kind-single-revoke-without use the same status.",
			r.sh.revokeBothAt, r.sh.con.id, r.sh.res.id),
		inv("NEG-010"), s.bytes(), expReqInvalid("E_REVOKED"))
}

// ----------------------------------------------------------------------
// Time (QT)
// ----------------------------------------------------------------------

func (r *reqBuilder) timeRules() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	b := r.base.bytes()
	r.addAt("time-issued-minus-60", "valid", t10("09:01:00"),
		"RFC-0007 QT1: verified at 09:01:00Z, issued_at (09:02:00Z) minus 60 s, the allowance for an agent clock ahead of the server's. VALID.",
		inv(), b, r.baseValid)
	r.addAt("time-issued-minus-61", "indeterminate", t10("09:00:59"),
		"RFC-0007 QT1: verified at 09:00:59Z, issued_at minus 61 s. INDETERMINATE E_REQUEST_NOT_YET_VALID; QT2 also runs and counts the chain (the status, issued at 09:00:00Z, is fresh), so authority is set.",
		inv(), b, r.baseValid.indet("E_REQUEST_NOT_YET_VALID"))
	r.addAt("time-expires-minus-1", "valid", t10("09:06:59"),
		"RFC-0007 QT1: verified at 09:06:59Z, one second before expires_at. VALID.",
		inv(), b, r.baseValid)
	r.addAt("time-at-expires", "indeterminate", t10("09:07:00"),
		"RFC-0007 QT1: verified at expires_at (09:07:00Z): the lifetime is exclusive of expires_at. INDETERMINATE E_REQUEST_EXPIRED, with authority and delegation_revocation set (both parts of QT run).",
		inv(), b, r.baseValid.indet("E_REQUEST_EXPIRED"))
	uncounted := reqOf(r.p, argsVerified).owned(r.alice, resR1, resR2)
	r.addAt("time-request-and-leaf-expired", "indeterminate", t10("10:00:00"),
		"RFC-0007 QT: verified at 10:00:00Z, after expires_at and at the leaf's not_after. QT1 notes E_REQUEST_EXPIRED, QT2 notes E_AUTHORITY_EXPIRED: INDETERMINATE E_REQUEST_EXPIRED (the first note), owner and resources set, authority null.",
		inv(), b, uncounted.indet("E_REQUEST_EXPIRED"))
	leafAt := func(name, code, desc, nb, na string) {
		l, st := r.one("alice", name, func(d *authority.Delegation) { d.NotBefore, d.NotAfter = nb, na })
		q := r.leafReq(l.id)
		s := r.with(q)
		s.dels, s.stats = vals(l.env), vals(st)
		r.add(name, "indeterminate", desc, inv(), s.bytes(), reqOf(q.Value(), argsVerified).owned(r.alice, resR1, resR2).indet(code))
	}
	leafAt("time-leaf-not-yet-valid", "E_AUTHORITY_NOT_YET_VALID",
		"RFC-0007 QT2, RFC-0003 C15: the request is within its lifetime and the leaf's window is 09:05:00Z to 10:05:00Z. INDETERMINATE E_AUTHORITY_NOT_YET_VALID, owner and resources set, authority null.",
		t10("09:05:00"), t10("10:05:00"))
	leafAt("time-leaf-expired", "E_AUTHORITY_EXPIRED",
		"RFC-0007 QT2, RFC-0003 C15: the request is within its lifetime and the leaf's window is 08:00:00Z to 09:03:00Z (not_after is exclusive). INDETERMINATE E_AUTHORITY_EXPIRED, owner and resources set, authority null.",
		t10("08:00:00"), t10("09:03:00"))
	s := r.base
	s.stats = nil
	r.add("time-leaf-stale", "indeterminate",
		"RFC-0007 QT2, RFC-0003 §9: the request is within its lifetime and the bundle has no status (no revocations member): the check=status leaf is not fresh. INDETERMINATE E_REVOCATION_STALE, owner and resources set, authority null.",
		inv("NEG-010"), s.bytes(), uncounted.indet("E_REVOCATION_STALE"))

	m60, _ := r.one("alice", "max age 60", func(d *authority.Delegation) { d.MaxAge = 60 })
	q := r.leafReq(m60.id)
	s = r.with(q)
	s.dels, s.stats = vals(m60.env), vals(g.status("alice", t10("09:02:00"), []string{m60.id}, nil))
	r.add("time-max-age-60-fresh", "valid",
		"RFC-0003 §9: max_age 60 and a status issued at 09:02:00Z, exactly at - max_age (both bounds inclusive). VALID; status_times [09:02:00Z].",
		inv("NEG-010"), s.bytes(), reqOf(q.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("fresh", []string{m60.id}, times(t10("09:02:00"))))
	s.stats = vals(g.status("alice", t10("09:01:59"), []string{m60.id}, nil))
	r.add("time-max-age-60-stale", "indeterminate",
		"RFC-0003 §9: max_age 60 and a status issued at 09:01:59Z, one second before at - max_age. INDETERMINATE E_REVOCATION_STALE.",
		inv("NEG-010"), s.bytes(), reqOf(q.Value(), argsVerified).owned(r.alice, resR1, resR2).indet("E_REVOCATION_STALE"))

	bad := r.with(r.req(func(q *request.Request) { q.Resource = resR3 })).bytes()
	r.add("time-invalid-within", "adversarial",
		"RFC-0007 §8.1, §9.1: the bundle of scope-resource-r3 verified at 09:03:00Z, within the request's lifetime. INVALID E_SCOPE.",
		inv(), bad, expReqInvalid("E_SCOPE"))
	r.addAt("time-invalid-after", "adversarial", t10("09:30:00"),
		"RFC-0007 §8.1, §9.1: the same bundle verified at 09:30:00Z, after the request's lifetime: an identical result (INVALID depends only on the bytes). INVALID E_SCOPE.",
		inv(), bad, expReqInvalid("E_SCOPE"))
}

// ----------------------------------------------------------------------
// Agreement binding (QA)
// ----------------------------------------------------------------------

func (r *reqBuilder) bindingRules() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	vAgr := g.rqAgr("V", "alice", "bob", "", "").Value()
	vid := agreement.VersionID(vAgr)
	aliceC := g.consent(vAgr, "alice", "resource-owner")
	bobC := g.consent(vAgr, "bob", "counterparty")
	embedded := agreement.Bundle(vAgr, aliceC, bobC)

	// boundTo is a leaf bound to version v with counterparty cp, its
	// status, and the request naming both.
	boundTo := func(label, v, cp string) (link, canonical.Value, request.Request) {
		l, st := r.one("alice", label, func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{v}, []string{cp} })
		return l, st, r.req(func(q *request.Request) { q.Authority = l.id; q.Agreement = v })
	}
	bL, bSt, bq := boundTo("bound", vid, r.bob)
	bs := r.with(bq)
	bs.dels, bs.stats, bs.agr = vals(bL.env), vals(bSt), vp(embedded)
	counted := reqOf(bq.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("fresh", []string{bL.id}, times(rqNB))
	r.add("bound-valid", "valid",
		fmt.Sprintf("RFC-0007 QA, §9.2: the bound baseline. The leaf adds agreements [V] and counterparties [bob]; the request names agreement V; the bundle embeds the RFC-0004 bundle of V (%s), an agreement between alice and bob with self-signed consents, VALID and within its validity period at 09:03:00Z. VALID; agreement {VALID, null, V, WITHIN_VALIDITY}.", vid),
		inv("NEG-002", "NEG-005"), bs.bytes(), counted.bound(summary("VALID", "", vid, "WITHIN_VALIDITY")))
	s := bs
	s.agr = nil
	r.add("bound-no-embedded", "indeterminate",
		"RFC-0007 QA step 1: the bound baseline without the embedded bundle. INDETERMINATE E_AGREEMENT_UNCONFIRMED; agreement with five null values; QT still runs, so authority is set.",
		inv("NEG-002"), s.bytes(), counted.indet("E_AGREEMENT_UNCONFIRMED").bound(summary("", "", "", "")))
	forged := set(bobC, "signature.value", S(identity.EncodeB64URL(ed25519.Sign(g.actors["bob"].sk, []byte("warded test vector forged: bound consent")))))
	s.agr = vp(agreement.Bundle(vAgr, aliceC, forged))
	r.add("bound-embedded-invalid", "adversarial",
		"RFC-0007 QA step 3: the embedded bundle of V is INVALID (bob's consent carries a signature by bob's key of another message: E_SIGNATURE). INVALID E_AGREEMENT.",
		inv("NEG-002"), s.bytes(), expReqInvalid("E_AGREEMENT"))
	vOther := g.rqAgr("V other", "alice", "bob", "", "").Value()
	s.agr = vp(g.fullBundle(vOther))
	r.add("bound-other-version", "adversarial",
		fmt.Sprintf("RFC-0007 QA step 5: the embedded bundle is the VALID bundle of another version V' (%s) between alice and bob, while the leaf and the request name V. INVALID E_AGREEMENT.", agreement.VersionID(vOther)),
		inv("NEG-002"), s.bytes(), expReqInvalid("E_AGREEMENT"))
	notParty := func(name, desc, owner, cp string) {
		a := g.rqAgr(name, owner, cp, "", "").Value()
		v := agreement.VersionID(a)
		l, st, q := boundTo(name, v, r.bob)
		s := r.with(q)
		s.dels, s.stats, s.agr = vals(l.env), vals(st), vp(g.fullBundle(a))
		r.add(name, "adversarial", desc, inv("NEG-002", "NEG-003"), s.bytes(), expReqInvalid("E_AGREEMENT"))
	}
	notParty("bound-owner-not-participant",
		"RFC-0007 QA step 5: the leaf, the request and the embedded VALID bundle name an agreement between bob and charlie; the owner, alice, is not a participant. INVALID E_AGREEMENT.", "bob", "charlie")
	notParty("bound-counterparty-not-participant",
		"RFC-0007 QA step 5: the leaf, the request and the embedded VALID bundle name an agreement between alice and charlie; the leaf's counterparty, bob, is not a participant. INVALID E_AGREEMENT.", "alice", "charlie")

	s = bs
	s.agr = vp(agreement.Bundle(vAgr, aliceC))
	r.add("bound-embedded-indeterminate", "indeterminate",
		"RFC-0007 QA step 6: the embedded bundle of V lacks bob's consent (INDETERMINATE E_CONSENT_MISSING). INDETERMINATE E_AGREEMENT_UNCONFIRMED; agreement {INDETERMINATE, E_CONSENT_MISSING, V, null}, copied from the embedded result.",
		inv("NEG-002"), s.bytes(), counted.indet("E_AGREEMENT_UNCONFIRMED").bound(summary("INDETERMINATE", "E_CONSENT_MISSING", vid, "")))
	window := func(name, desc, nb, na, w string) {
		a := g.rqAgr(name, "alice", "bob", nb, na).Value()
		v := agreement.VersionID(a)
		l, st, q := boundTo(name, v, r.bob)
		s := r.with(q)
		s.dels, s.stats, s.agr = vals(l.env), vals(st), vp(g.fullBundle(a))
		exp := reqOf(q.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("fresh", []string{l.id}, times(rqNB))
		r.add(name, "indeterminate", desc, inv("NEG-002"), s.bytes(), exp.indet("E_AGREEMENT_UNCONFIRMED").bound(summary("VALID", "", v, w)))
	}
	window("bound-before-validity",
		"RFC-0007 QA step 6, RFC-0004 R4: the embedded bundle is VALID with validity 2026-12-11 to 2027-12-11: window BEFORE_VALIDITY at 09:03:00Z. INDETERMINATE E_AGREEMENT_UNCONFIRMED; the summary copied.",
		"2026-12-11T00:00:00Z", "2027-12-11T00:00:00Z", "BEFORE_VALIDITY")
	window("bound-after-validity",
		"RFC-0007 QA step 6, RFC-0004 R4: the embedded bundle is VALID with validity 2026-12-01 to 2026-12-09: window AFTER_VALIDITY. INDETERMINATE E_AGREEMENT_UNCONFIRMED; the summary copied.",
		"2026-12-01T00:00:00Z", "2026-12-09T00:00:00Z", "AFTER_VALIDITY")

	cdS := g.link(g.cdel("alice", "agent-a", "stale"))
	s = bs
	s.agr = vp(agreement.BundleWith(vAgr, vals(g.dconsent(vAgr, "alice", "resource-owner", "agent-a", cdS.id), bobC), vals(cdS.env),
		vals(g.status("alice", t10("07:59:00"), []string{cdS.id}, nil))))
	r.add("bound-embedded-stale", "indeterminate",
		"RFC-0007 QA step 6, RFC-0003 §9: in the embedded bundle of V, alice's consent is signed by agent-a under a consent delegation (max_age 3600) whose only status was issued at 07:59:00Z, older than max_age at 09:03:00Z: the embedded run is INDETERMINATE E_REVOCATION_STALE. INDETERMINATE E_AGREEMENT_UNCONFIRMED; agreement {INDETERMINATE, E_REVOCATION_STALE, V, null}.",
		inv("NEG-002", "NEG-010"), s.bytes(), counted.indet("E_AGREEMENT_UNCONFIRMED").bound(summary("INDETERMINATE", "E_REVOCATION_STALE", vid, "")))
	s.agr = vp(set(embedded, "spec", S("warded/0.9")))
	r.add("bound-embedded-spec-0-9", "indeterminate",
		`RFC-0007 QA step 4: the embedded bundle declares "warded/0.9"; its run halts at RFC-0004 B1. INDETERMINATE E_AGREEMENT_UNCONFIRMED; agreement {INDETERMINATE, E_UNSUPPORTED_SPEC, null, null}.`,
		inv(), s.bytes(), counted.indet("E_AGREEMENT_UNCONFIRMED").bound(summary("INDETERMINATE", "E_UNSUPPORTED_SPEC", "", "")))
	s.agr = vp(g.fullBundle(g.rqAgr("bound-after-validity", "alice", "bob", "2026-12-01T00:00:00Z", "2026-12-09T00:00:00Z").Value()))
	r.add("bound-order-version-before-window", "adversarial",
		"RFC-0007 QA (order): the embedded bundle is that of bound-after-validity, another version than V and outside its validity period. Step 5 fails before step 6 can note: INVALID E_AGREEMENT (a failure is decided before any note that depends on at).",
		inv(), s.bytes(), expReqInvalid("E_AGREEMENT"))

	// Step 5 runs on every embedded run that is neither INVALID nor
	// halted at RFC-0004 B1, INDETERMINATE ones included, before step 6
	// notes: an INDETERMINATE run whose bytes fail step 5 is E_AGREEMENT.
	consentMissing := func(a canonical.Value) canonical.Value {
		return agreement.Bundle(a, g.consent(a, "alice", "resource-owner"))
	}
	s = bs
	s.agr = vp(consentMissing(vOther))
	r.add("bound-indeterminate-other-version", "adversarial",
		fmt.Sprintf("RFC-0007 QA steps 5 and 6 (order): the embedded bundle is that of another version V' (%s) between alice and bob, without bob's consent: alone it is INDETERMINATE E_CONSENT_MISSING with version_id V'. The leaf and the request name V. Step 5 runs on the INDETERMINATE run and fails before step 6 can note: INVALID E_AGREEMENT, whatever the verification time.", agreement.VersionID(vOther)),
		inv("NEG-002"), s.bytes(), expReqInvalid("E_AGREEMENT"))
	acAgr := g.rqAgr("bound-indeterminate-counterparty-not-participant", "alice", "charlie", "", "").Value()
	acL, acSt, acQ := boundTo("bound-indeterminate-counterparty-not-participant", agreement.VersionID(acAgr), r.bob)
	s = r.with(acQ)
	s.dels, s.stats, s.agr = vals(acL.env), vals(acSt), vp(consentMissing(acAgr))
	r.add("bound-indeterminate-counterparty-not-participant", "adversarial",
		"RFC-0007 QA steps 5 and 6 (order): the leaf (counterparty bob), the request and the embedded bundle name an agreement between alice and charlie whose bundle lacks charlie's consent: alone it is INDETERMINATE E_CONSENT_MISSING. bob is not a participant: step 5 fails before step 6 can note. INVALID E_AGREEMENT.",
		inv("NEG-002", "NEG-003"), s.bytes(), expReqInvalid("E_AGREEMENT"))

	// A version 2 of V embedded without its lineage: the embedded run halts
	// at RFC-0004 A7.1 with version_id set. Only a run halted at B1
	// (version_id null) ends QA at step 4; this one goes on to steps 5
	// and 6.
	v2 := nextVersion(g.rqAgr("V", "alice", "bob", "", ""), "request V2", "2026-12-09T12:00:00Z").Value()
	v2ID := agreement.VersionID(v2)
	v2Lineage := []canonical.Value{vAgr}
	noLineage := agreement.Bundle(v2, g.vconsent(v2, v2Lineage, "alice", "resource-owner"), g.vconsent(v2, v2Lineage, "bob", "counterparty"))
	v2L, v2St, v2Q := boundTo("bound V2", v2ID, r.bob)
	s = r.with(v2Q)
	s.dels, s.stats, s.agr = vals(v2L.env), vals(v2St), vp(noLineage)
	r.add("bound-embedded-lineage-missing", "indeterminate",
		fmt.Sprintf("RFC-0007 QA steps 4 to 6, RFC-0004 A7.1, §9.3: the leaf and the request are bound to V2 (%s), a version 2 of V (base V), and the bundle embeds V2 with both consents but without its lineage. The embedded run halts at RFC-0004 A7.1 (E_LINEAGE_MISSING) with version_id V2 set: only a run halted at B1 ends QA at step 4, so step 5 runs and passes (same version; alice and bob are participants) and step 6 notes. INDETERMINATE E_AGREEMENT_UNCONFIRMED; agreement {INDETERMINATE, E_LINEAGE_MISSING, V2, null}, copied from the embedded result; QT still runs, so authority is set.", v2ID),
		inv("NEG-002"), s.bytes(), reqOf(v2Q.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("fresh", []string{v2L.id}, times(rqNB)).
			indet("E_AGREEMENT_UNCONFIRMED").bound(summary("INDETERMINATE", "E_LINEAGE_MISSING", v2ID, "")))
	s = bs
	s.agr = vp(noLineage)
	r.add("bound-lineage-missing-other-version", "adversarial",
		"RFC-0007 QA step 5, RFC-0004 A7.1: the bound baseline (leaf and request bound to V) embedding the bundle of bound-embedded-lineage-missing, V2 without its lineage, whose run halts at RFC-0004 A7.1 with version_id V2. That run is not halted at B1, so step 5 compares V2 with V and fails: INVALID E_AGREEMENT.",
		inv("NEG-002"), s.bytes(), expReqInvalid("E_AGREEMENT"))

	revokeCon := g.status("alice", t10("09:01:00"), nil, []string{r.sh.con.id})
	aliceD := g.dconsent(vAgr, "alice", "resource-owner", "agent-a", r.sh.con.id)
	s = bs
	s.stats = vals(bSt, revokeCon)
	s.agr = vp(agreement.BundleWith(vAgr, vals(aliceD, bobC), vals(r.sh.con.env), vals(r.sh.conSt)))
	indep := counted.bound(summary("VALID", "", vid, "WITHIN_VALIDITY"))
	r.add("bound-independence-request-only", "adversarial",
		"RFC-0007 QA step 2, §5.1: in the embedded bundle of V, alice's consent is signed by agent-a under alice's consent delegation, listed as active by a fresh status; the request bundle also holds an alice status (09:01:00Z) revoking only that consent delegation. The two runs are independent: the request bundle's statuses never apply to the embedded bundle. VALID; agreement {VALID, null, V, WITHIN_VALIDITY}.",
		inv("NEG-010"), s.bytes(), indep)
	r.keep("bound-independence-request-only", s, indep)
	s.agr = vp(agreement.BundleWith(vAgr, vals(aliceD, bobC), vals(r.sh.con.env), vals(r.sh.conSt, revokeCon)))
	r.add("bound-independence-both", "adversarial",
		"RFC-0007 QA step 3: as bound-independence-request-only with the revoking status also in the embedded bundle, whose run is INVALID E_REVOKED. INVALID E_AGREEMENT.",
		inv("NEG-010"), s.bytes(), expReqInvalid("E_AGREEMENT"))
	s = r.with(r.req(func(q *request.Request) { q.Authority = bL.id; q.Agreement = vid; q.Resource = resR3 }))
	s.dels, s.stats, s.agr = vals(bL.env), vals(bSt), vp(embedded)
	r.add("bound-scope-r3", "adversarial",
		"RFC-0007 QS: the bound baseline with the request for R3, which the leaf (resources [R1, R2]) does not list. A binding never widens: INVALID E_SCOPE.",
		inv("NEG-005"), s.bytes(), expReqInvalid("E_SCOPE"))
}

// ----------------------------------------------------------------------
// did:warded owners (K1–K9, D9, S8)
// ----------------------------------------------------------------------

func (r *reqBuilder) wardedOwners() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	k := g.alice()
	aw := g.did("alice-w")
	wD := g.rdel("alice-w", "agent-a", "alice-w owner")
	wL := g.link(wD) // signed by alice-op-1
	wSt := g.status("alice-w", rqNB, []string{wL.id}, nil)
	stBy := func(id, key string) canonical.Value {
		return authority.SignStatus(authority.Status{Issuer: aw, IssuedAt: rqNB, Active: []string{id}}.Value(), g.actors[key].sk)
	}
	wq := r.leafReq(wL.id)
	ws := r.with(wq)
	ws.dels, ws.stats, ws.kes = vals(wL.env), vals(wSt), kenvs(k.inc)
	resolved := reqOf(wq.Value(), argsVerified).owned(aw, resR1, resR2)
	wv := resolved.counted("fresh", []string{wL.id}, times(rqNB))
	sup := g.basis("alice-w", "alice-op-1", "superseded")
	r.add("warded-owner", "valid",
		"RFC-0007 §9.2, RFC-0002 §7.1: the root is issued by alice-w (a did:warded) to agent-a and signed by alice-op-1, the op key of her inception; her status, also signed by alice-op-1, lists it as active; key_events holds her inception. VALID; key_revocation unchecked (the chain was counted and the owner is a did:warded); identities reports alice-w (sequence 0); key_basis [] (alice-op-1 is current).",
		inv("NEG-003", "NEG-010"), ws.bytes(), wv.keys("unchecked", []idReport{g.report(k.inc, -1)}))
	s := ws
	s.stats, s.kes = vals(stBy(wL.id, "alice-op-2")), kenvs(k.inc, k.r1)
	soft := wv.keys("unchecked", []idReport{g.report(k.r1, -1)}, sup)
	r.add("warded-owner-soft-rotation", "valid",
		"RFC-0002 §7.1 KS6: after alice-w's soft rotation 1 to alice-op-2 (in key_events), the root is still signed by alice-op-1 and the status by alice-op-2. VALID; key_basis [{alice-w, alice-op-1, superseded}]; report sequence 1.",
		inv("NEG-010"), s.bytes(), soft)
	r.keep("warded-owner-soft-rotation", s, soft)

	retD := g.rdel("alice-w", "agent-a", "alice-w owner after rotation 1")
	retL := g.link(retD)
	rq := r.leafReq(retL.id)
	s = r.with(rq)
	s.dels, s.stats, s.kes = vals(retL.env), vals(g.status("alice-w", rqNB, []string{retL.id}, nil)), kenvs(k.inc, k.r1)
	r.add("warded-owner-retired-key-mints", "adversarial",
		"RFC-0002 §7.1 KS6, RFC-0007 §11.1, §13: after alice-w's soft rotation 1 to alice-op-2, a new root and a status listing it as active are both signed by alice-op-1 and dated after the rotation (window and issued_at 2026-12-10T09:00:00Z; key events carry no time). A retired key that was never declared compromised keeps minting authority that counts: VALID, key_basis [{alice-w, alice-op-1, superseded}]. The defence is the server's storage rule: it assembles bundles only from statements it stored when they were issued (RFC-0007 §11.1), and an owner who suspects a key declares it compromised.",
		inv("NEG-010"), s.bytes(), reqOf(rq.Value(), argsVerified).owned(aw, resR1, resR2).counted("fresh", []string{retL.id}, times(rqNB)).keys("unchecked", []idReport{g.report(k.r1, -1)}, sup))

	s = ws
	s.stats, s.kes = vals(stBy(wL.id, "alice-op-2")), kenvs(k.inc, k.r1h)
	r.add("warded-owner-compromised", "indeterminate",
		"RFC-0007 C10, RFC-0002 §7.1 KS5: alice-w's hard rotation 1 to alice-op-2 declares alice-op-1 compromised; the root is signed by alice-op-1 (not sealed), the status by alice-op-2. D9 records E_KEY_COMPROMISED, which C10 notes: INDETERMINATE E_KEY_COMPROMISED, owner null (the chain is not resolved), key_revocation unsupported; report sequence 1, compromised [alice-op-1]; key_basis [].",
		inv("NEG-003"), s.bytes(), reqOf(wq.Value(), argsVerified).indet("E_KEY_COMPROMISED").keys(keyRevocation, []idReport{g.report(k.r1h, -1, "alice-op-1")}))
	r1hSeal := g.rotate(k.inc, rot{label: "alice-w hard rotation 1 sealing the request root", op: "alice-op-2", rots: names("alice-rot-", 4, 6),
		compromised: []string{"alice-op-1"}, seals: []string{keylog.Seal(authority.TagDelegation, wD.Value())},
		signers: []string{"alice-rot-1", "alice-rot-2", "alice-op-2"}})
	s.kes = kenvs(k.inc, r1hSeal)
	r.add("warded-owner-compromised-sealed", "valid",
		"RFC-0002 §5.5, §7.1 KS5: as warded-owner-compromised with the root sealed in the hard rotation (it lists seal(\"warded/v1/delegation\", root payload)). VALID; key_basis [{alice-w, alice-op-1, sealed}]; report sequence 1, compromised [alice-op-1].",
		inv("NEG-003"), s.bytes(), wv.keys("unchecked", []idReport{g.report(r1hSeal, -1, "alice-op-1")}, g.basis("alice-w", "alice-op-1", "sealed")))

	s = ws
	s.kes = nil
	r.add("warded-owner-kel-missing", "indeterminate",
		"RFC-0004 S8, RFC-0007 C10, RFC-0002 §7.1 KS1: warded-owner without key_events. S8 notes E_KEL_MISSING for alice-w's status (its key is in no presented chain) and D9 records it for the root: INDETERMINATE E_KEL_MISSING, owner null; alice-w reported with tip, sequence, terminal and fork null.",
		inv("NEG-003"), s.bytes(), reqOf(wq.Value(), argsVerified).indet("E_KEL_MISSING").keys(keyRevocation, []idReport{noReport(aw)}))
	takeover := g.rotate(k.inc, rot{label: "alice-w rotation 1 by mallory", op: "mallory-op", m: 1, rots: []string{"mallory-rot-1"},
		signers: []string{"mallory-op", "mallory-rot-1"}})
	s.kes = kenvs(k.inc, takeover)
	r.add("warded-owner-unauthorized-rotation", "adversarial",
		"RFC-0002 K9, §9.5: warded-owner plus a rotation 1 chained to alice-w's inception naming mallory-op, signed by mallory-op and mallory-rot-1, keys the inception never committed to. INVALID E_KEL_AUTHORITY, key_revocation unsupported.",
		inv("NEG-003"), s.bytes(), expReqInvalid("E_KEL_AUTHORITY"))

	expD := g.rdel("alice-w", "agent-a", "alice-w expired")
	expD.NotBefore, expD.NotAfter = t10("08:00:00"), t10("09:03:00")
	expL := g.link(expD)
	eq := r.leafReq(expL.id)
	s = r.with(eq)
	s.dels, s.stats, s.kes = vals(expL.env), vals(g.status("alice-w", rqNB, []string{expL.id}, nil)), kenvs(k.inc)
	r.add("warded-owner-leaf-expired", "indeterminate",
		"RFC-0007 §9.2, QT2: a root of alice-w (signed by alice-op-1) whose window is 08:00:00Z to 09:03:00Z. INDETERMINATE E_AUTHORITY_EXPIRED; owner alice-w; key_revocation unsupported (the chain was not counted); identities reports alice-w.",
		inv("NEG-010"), s.bytes(), reqOf(eq.Value(), argsVerified).owned(aw, resR1, resR2).indet("E_AUTHORITY_EXPIRED").keys(keyRevocation, []idReport{g.report(k.inc, -1)}))

	bobW := g.did("bob-w")
	vbw := g.rqAgr("V alice bob-w", "alice", "bob-w", "", "").Value()
	vbwID := agreement.VersionID(vbw)
	bL, bSt := r.one("alice", "bound bob-w", func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{vbwID}, []string{bobW} })
	bq := r.req(func(q *request.Request) { q.Authority = bL.id; q.Agreement = vbwID })
	s = r.with(bq)
	s.dels, s.stats, s.kes, s.agr = vals(bL.env), vals(bSt), kenvs(g.incs["bob-w"]), vp(g.fullBundle(vbw))
	r.add("warded-bound-counterparty-key-events", "indeterminate",
		"RFC-0007 §5.1, QA step 6: a request bound to an agreement between alice and bob-w (the leaf's counterparty), with bob-w's inception in the request bundle's key_events but not in the embedded bundle, whose run is INDETERMINATE E_KEL_MISSING (bob-w's consent is not counted). The request bundle's key events never apply to the embedded bundle: INDETERMINATE E_AGREEMENT_UNCONFIRMED; agreement {INDETERMINATE, E_KEL_MISSING, V, null}; identities [] (the request run judges no did:warded).",
		inv("NEG-003"), s.bytes(), reqOf(bq.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("fresh", []string{bL.id}, times(rqNB)).
			indet("E_AGREEMENT_UNCONFIRMED").bound(summary("INDETERMINATE", "E_KEL_MISSING", vbwID, "")))
}

// ----------------------------------------------------------------------
// Every code (K, D, S, C10, Q1)
// ----------------------------------------------------------------------

func (r *reqBuilder) everyCode() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	k := g.alice()
	binc := g.incs["bob-w"]
	bincSigs := sigsOf(binc.env)
	rejected := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	counted := r.baseValid

	// Key events in the baseline bundle (alice, a did:key, is the owner).
	ke := func(name, code, what string, elems ...canonical.Value) {
		s := r.base
		s.kes = elems
		if code == "E_UNSUPPORTED_ALG" || code == "E_UNSUPPORTED_KEY_EVENT" {
			r.add(name, "indeterminate", "RFC-0007 §8.5, RFC-0002 §6: the baseline with key_events holding "+what+". The note does not stop the run: INDETERMINATE "+code+", the chain counted.",
				inv(), s.bytes(), counted.indet(code))
			return
		}
		r.add(name, "invalid", "RFC-0007 §8.5, RFC-0002 §6: the baseline with key_events holding "+what+" ("+code+").", inv(), s.bytes(), expReqInvalid(code))
	}
	ke("code-k1-schema", "E_SCHEMA", "the inception of bob-w with a spec member (K1)", g.signKE(set(binc.payload, "spec", S(agreement.Spec)), "bob-op-1"))
	ke("code-k1-reserved-type", "E_UNSUPPORTED_KEY_EVENT", `an element of the reserved type "warded.key-event.witness" (K1)`, g.witness())
	ke("code-k2-key", "E_KEY", fmt.Sprintf("an inception of bob-w whose op key is %s (RFC-0006 §6.5 entry 1) (K2)", identity.RejectedEncodings[0]),
		g.signKE(set(binc.payload, "key", S(rejected)), "bob-op-1"))
	ke("code-k3-duplicate", "E_DUPLICATE_KEY_EVENT", "the inception of bob-w twice (K3)", binc.env, binc.env)
	ke("code-k4-alg", "E_UNSUPPORTED_ALG", `the inception of bob-w whose signature has alg "X" (K4)`, withSigs(binc.env, set(bincSigs[0], "alg", S("X"))))
	ke("code-k5-encoding", "E_SIGNATURE_ENCODING", "the inception of bob-w whose signature value decodes to 63 bytes (K5)", withSigs(binc.env, set(bincSigs[0], "value", S(badEncoding))))
	ke("code-k6-signature", "E_SIGNATURE", "the inception of bob-w whose signature is a signature by bob-op-1 of another message (K6)", withSigs(binc.env, g.forged(bincSigs[0], "inception in a request bundle")))
	ke("code-k7-kel", "E_KEL", "an inception (op key mallory-op) committing to its own op key (K7)", g.incept("mallory-w self-commitment", "mallory-op", 1, "mallory-op", "mallory-rot-1").env)
	ke("code-k7-kel-authority", "E_KEL_AUTHORITY", "the inception of bob-w signed by mallory-op only (K7)", g.signKE(binc.payload, "mallory-op"))
	ke("code-k9-kel", "E_KEL", "alice-w's inception and a rotation 1 with sequence 2 (K9 clause 1)", k.inc.env,
		g.signKE(set(k.r1.payload, "sequence", canonical.Int(2)), "alice-rot-1", "alice-rot-2", "alice-op-2"))

	// Delegations.
	resP := r.sh.res.env
	payload, _ := resP.Get("payload")
	dl := func(name, code, what string, dels ...canonical.Value) {
		s := r.base
		s.dels = dels
		cat := "invalid"
		if code == "E_UNSUPPORTED_ALG" {
			cat = "indeterminate"
		}
		exp := expReqInvalid(code)
		if code == "E_UNSUPPORTED_ALG" {
			exp = reqOf(r.p, argsVerified).indet(code)
		}
		r.add(name, cat, "RFC-0007 §8.5, RFC-0004 §8.5: "+what+" ("+code+").", inv(), s.bytes(), exp)
	}
	dl("code-d1-schema", "E_SCHEMA", "the leaf, a resource delegation, also carries roles [resource-owner] (D1, kind rule)",
		authority.SignDelegation(set(payload, "roles", canonical.Array(S("resource-owner"))), g.actors["alice"].sk))
	badAud := g.rdel("alice", "agent-a", "rejected audience")
	badAud.Audience = identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[2]))
	dl("code-d2-key", "E_KEY", fmt.Sprintf("an unused delegation from alice whose audience key is %s (RFC-0006 §6.5 entry 3) beside the chain (D2: every element is validated)", identity.RejectedEncodings[2]),
		r.sh.res.env, g.link(badAud).env)
	eq := g.rdel("alice", "agent-a", "equal bounds")
	eq.NotAfter = eq.NotBefore
	dl("code-d3-validity", "E_VALIDITY", "the leaf's not_before equals its not_after (D3)", g.link(eq).env)
	dl("code-d4-duplicate", "E_DUPLICATE_DELEGATION", "the leaf twice (D4)", r.sh.res.env, r.sh.res.env)
	dl("code-d5-signer-mismatch", "E_SIGNER_MISMATCH", "the leaf, issued by alice, signed by mallory (D5)", authority.SignDelegation(payload, g.actors["mallory"].sk))
	wD := g.rdel("alice-w", "agent-a", "alice-w rejected signer")
	dl("code-d5-key", "E_KEY", fmt.Sprintf("an unused delegation issued by alice-w whose signature.key is %s (D5: for a did:warded issuer, signature.key satisfies rules 5–6)", identity.RejectedEncodings[0]),
		r.sh.res.env, agreement.Envelope(wD.Value(), agreement.AlgEd25519, rejected, sigValue(r.sh.res.env)))
	dl("code-d6-link-alg-x", "E_UNSUPPORTED_ALG", `the leaf's signature has alg "X": D6 notes E_UNSUPPORTED_ALG and C10 reaches a link unusable at D6, so the chain is not resolved; owner, resources, authority, delegation_revocation and agreement null, the request fields set`,
		set(r.sh.res.env, "signature.alg", S("X")))
	dl("code-d7-encoding", "E_SIGNATURE_ENCODING", "the leaf's signature has S = L (D7)", sigSL(r.sh.res.env))
	dl("code-d8-signature", "E_SIGNATURE", `the leaf signed by alice under "warded/v1/consent" (D8)`, g.signWithTag(agreement.TagConsent, payload, "alice"))

	// Statuses.
	stP, _ := r.sh.resSt.Get("payload")
	st := func(name, code, what string, sts ...canonical.Value) {
		s := r.base
		s.stats = sts
		r.add(name, "invalid", "RFC-0007 §8.5, RFC-0004 §8.6: "+what+" ("+code+").", inv(), s.bytes(), expReqInvalid(code))
	}
	st("code-s1-schema", "E_SCHEMA", "alice's status lists the leaf in both active and revoked (S1)",
		g.status("alice", rqNB, []string{r.sh.res.id}, []string{r.sh.res.id}))
	st("code-s2-key", "E_KEY", fmt.Sprintf("a status whose issuer is %s (RFC-0006 §6.5 entry 1) (S2)", identity.RejectedEncodings[0]),
		r.sh.resSt, agreement.Envelope(authority.Status{Issuer: rejected, IssuedAt: rqNB}.Value(), agreement.AlgEd25519, rejected, sigValue(r.sh.resSt)))
	st("code-s3-duplicate", "E_DUPLICATE_REVOCATION", "alice's status twice (S3)", r.sh.resSt, r.sh.resSt)
	st("code-s4-signer-mismatch", "E_SIGNER_MISMATCH", "alice's status signed by mallory (S4)", authority.SignStatus(stP, g.actors["mallory"].sk))
	st("code-s4-key", "E_KEY", fmt.Sprintf("a status of alice-w whose signature.key is %s (S4)", identity.RejectedEncodings[0]),
		r.sh.resSt, agreement.Envelope(authority.Status{Issuer: g.did("alice-w"), IssuedAt: rqNB}.Value(), agreement.AlgEd25519, rejected, sigValue(r.sh.resSt)))
	s := r.base
	s.stats = vals(r.sh.resSt, set(g.status("bob", rqNB, nil, nil), "signature.alg", S("X")))
	r.add("code-s5-alg", "indeterminate",
		`RFC-0004 S5: the baseline plus a status of bob whose signature has alg "X". INDETERMINATE E_UNSUPPORTED_ALG; the chain counted (alice's status is usable).`,
		inv(), s.bytes(), counted.indet("E_UNSUPPORTED_ALG"))
	st("code-s6-encoding", "E_SIGNATURE_ENCODING", "alice's status signature has S = L (S6)", sigSL(r.sh.resSt))
	st("code-s7-signature", "E_SIGNATURE", `alice's status signed under "warded/v1/delegation" (S7)`, g.signWithTag(authority.TagDelegation, stP, "alice"))
	s.stats = vals(r.sh.resSt, g.status("bob-w", rqNB, nil, nil))
	r.add("code-s8-kel-missing", "indeterminate",
		"RFC-0004 S8: the baseline plus a status of bob-w (signed by bob-op-1) without key events of bob-w: its key is in no presented chain, so S8 notes E_KEL_MISSING. INDETERMINATE E_KEL_MISSING; the chain counted; identities reports bob-w with tip, sequence, terminal and fork null.",
		inv(), s.bytes(), counted.indet("E_KEL_MISSING").keys(keyRevocation, []idReport{noReport(g.did("bob-w"))}))

	aw := g.did("alice-w")
	wL := g.link(g.rdel("alice-w", "agent-a", "alice-w owner"))
	wq := r.leafReq(wL.id)
	s = r.with(wq)
	s.dels, s.kes = vals(wL.env), kenvs(k.inc)
	s.stats = vals(g.status("alice-w", rqNB, []string{wL.id}, nil),
		authority.SignStatus(authority.Status{Issuer: aw, IssuedAt: rqNB, Revoked: []string{wL.id}}.Value(), g.actors["mallory-op"].sk))
	r.add("code-s8-key-unknown", "adversarial",
		"RFC-0004 S8, RFC-0002 §9.5: warded-owner plus a status naming alice-w as issuer, signed by mallory-op, that lists the root in revoked. mallory-op is in no chain of alice-w: S8 notes E_KEY_UNKNOWN and the status revokes nothing. INDETERMINATE E_KEY_UNKNOWN; the chain counted; key_revocation unchecked.",
		inv("NEG-003"), s.bytes(), reqOf(wq.Value(), argsVerified).owned(aw, resR1, resR2).counted("fresh", []string{wL.id}, times(rqNB)).
			indet("E_KEY_UNKNOWN").keys("unchecked", []idReport{g.report(k.inc, -1)}))
	unresolved := func(q request.Request) reqExpected { return reqOf(q.Value(), argsVerified) }
	op2 := g.rdel("alice-w", "agent-a", "alice-w signed by alice-op-2")
	op2P := op2.Value()
	op2L := link{d: op2, id: authority.DelegationID(op2P), env: authority.SignDelegation(op2P, g.actors["alice-op-2"].sk)}
	oq := r.leafReq(op2L.id)
	s = r.with(oq)
	s.dels, s.stats, s.kes = vals(op2L.env), vals(g.status("alice-w", rqNB, []string{op2L.id}, nil)), kenvs(k.inc)
	r.add("code-c10-key-unknown", "indeterminate",
		"RFC-0007 C10, RFC-0002 §7.1 KS3: alice-w's root is signed by alice-op-2 while key_events holds only her inception. D9 records E_KEY_UNKNOWN, which C10 notes: INDETERMINATE E_KEY_UNKNOWN, owner null.",
		inv("NEG-003"), s.bytes(), unresolved(oq).indet("E_KEY_UNKNOWN").keys(keyRevocation, []idReport{g.report(k.inc, -1)}))
	none := func(label, key string) link {
		d := g.rdel("alice-w", "agent-a", label)
		d.Check, d.MaxAge = authority.CheckNone, 0
		p := d.Value()
		return link{d: d, id: authority.DelegationID(p), env: authority.SignDelegation(p, g.actors[key].sk)}
	}
	nl := none("alice-w check none", "alice-op-1")
	nq := r.leafReq(nl.id)
	s = r.with(nq)
	s.dels, s.stats = vals(nl.env), nil
	r.add("code-c10-kel-missing", "indeterminate",
		"RFC-0007 C10, RFC-0002 §7.1 KS1: a check=none root of alice-w signed by alice-op-1, no status and no key events. D9 records E_KEL_MISSING, which C10 notes: INDETERMINATE E_KEL_MISSING, owner null.",
		inv("NEG-003"), s.bytes(), unresolved(nq).indet("E_KEL_MISSING").keys(keyRevocation, []idReport{noReport(aw)}))
	fl := none("alice-w fork", "alice-op-2")
	fq := r.leafReq(fl.id)
	s = r.with(fq)
	s.dels, s.stats, s.kes = vals(fl.env), nil, kenvs(k.inc, k.r1, k.r1b)
	r.add("code-c10-kel-duplicity", "indeterminate",
		"RFC-0007 C10, RFC-0002 §7.1 KS4: alice-w's key events fork at sequence 1 (rotation 1 naming alice-op-2, and another naming alice-op-4); a check=none root signed by alice-op-2, which only one branch introduces. D9 records E_KEL_DUPLICITY, which C10 notes: INDETERMINATE E_KEL_DUPLICITY, owner null; report fork 1.",
		inv("NEG-003"), s.bytes(), unresolved(fq).indet("E_KEL_DUPLICITY").keys(keyRevocation, []idReport{g.report(k.inc, 1)}))

	pub := g.actors["server-g"].sk.Public().(ed25519.PublicKey)
	badServer := didFromBytes(append([]byte{0xec, 0x01}, pub...))
	r.add("code-q1-server-syntax", "invalid",
		fmt.Sprintf("RFC-0007 Q1, RFC-0002 §3.1 rule 3: the request's server is %s, a did:key whose decoded bytes start with 0xEC 0x01 instead of 0xED 0x01 (E_SCHEMA).", badServer),
		inv(), r.withP(set(r.p, "server", S(badServer))).bytes(), expReqInvalid("E_SCHEMA"))
}

// ----------------------------------------------------------------------
// Order of codes
// ----------------------------------------------------------------------

func (r *reqBuilder) orderRules() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	r3 := r.req(func(q *request.Request) { q.Resource = resR3 })
	s := r.with(r3)
	s.args = vp(sendArgs("Hello Bop"))
	r.add("order-args-before-scope", "adversarial",
		"RFC-0007 §8.1: a disclosed arguments mismatch and resource R3. Q5 runs before QS: INVALID E_REQUEST_ARGS.",
		inv(), s.bytes(), expReqInvalid("E_REQUEST_ARGS"))
	s = r.base
	s.args = vp(sendArgs("Hello Bop"))
	s.agr = vp(g.fullBundle(g.rqAgr("V", "alice", "bob", "", "").Value()))
	r.add("order-q5-schema-before-args", "adversarial",
		"RFC-0007 Q5: a disclosed arguments mismatch and an embedded agreement that the request does not name. Step 1 runs before step 2: INVALID E_SCHEMA.",
		inv(), s.bytes(), expReqInvalid("E_SCHEMA"))
	payload, _ := r.sh.res.env.Get("payload")
	s = r.with(r3)
	s.dels = vals(g.signWithTag(agreement.TagConsent, payload, "alice"))
	r.add("order-d8-before-scope", "adversarial",
		`RFC-0007 §8.1: the leaf signed under "warded/v1/consent" and resource R3. D8 runs before QS: INVALID E_SIGNATURE.`,
		inv(), s.bytes(), expReqInvalid("E_SIGNATURE"))
	missing := r.leafReq(fillerID("order missing leaf"))
	s = r.base.withEnv(set(g.signReq(missing.Value(), "agent-a"), "payload.action", S(actRead)))
	r.add("order-request-signature-before-missing", "adversarial",
		"RFC-0007 §8.1: the request names an absent leaf and its payload was changed after signing. Q4 fails before C10 could note: INVALID E_SIGNATURE.",
		inv(), s.bytes(), expReqInvalid("E_SIGNATURE"))
	ls, sts := r.chain2("order amplification", func(d *authority.Delegation) { d.Servers = []string{r.serverG} },
		func(d *authority.Delegation) { d.Servers = []string{r.serverG, r.serverH} })
	s = r.with(r.req(func(q *request.Request) { q.Authority = ls[1].id; q.Resource = resR3 }))
	s.dels, s.stats = envs(ls), sts
	r.add("order-amplification-before-scope", "adversarial",
		"RFC-0007 §8.1: a leaf that amplifies servers (servers [server-g, server-h] under a root granting [server-g]) and a request for R3, which the leaf (resources [R1]) does not list. C12 runs before QS: INVALID E_AMPLIFICATION.",
		inv(), s.bytes(), expReqInvalid("E_AMPLIFICATION"))
	s = r.with(r3)
	s.stats = vals(r.sh.resSt, g.status("alice", t10("09:01:00"), nil, []string{r.sh.res.id}))
	r.add("order-scope-before-revoked", "adversarial",
		"RFC-0007 §8.1: resource R3 and a revoked leaf. QS runs before C14: INVALID E_SCOPE.",
		inv(), s.bytes(), expReqInvalid("E_SCOPE"))

	vAgr := g.rqAgr("V", "alice", "bob", "", "").Value()
	vid := agreement.VersionID(vAgr)
	bL, bSt := r.one("alice", "bound", func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{vid}, []string{r.bob} })
	s = r.with(r.req(func(q *request.Request) { q.Authority = bL.id; q.Agreement = vid }))
	s.dels = vals(bL.env)
	s.stats = vals(bSt, g.status("alice", t10("09:01:00"), nil, []string{bL.id}))
	s.agr = vp(g.fullBundle(g.rqAgr("V other", "alice", "bob", "", "").Value()))
	r.add("order-revoked-before-agreement", "adversarial",
		"RFC-0007 §8.1: a revoked bound leaf and an embedded agreement bundle of another version. C14 runs before QA: INVALID E_REVOKED.",
		inv(), s.bytes(), expReqInvalid("E_REVOKED"))
	r.add("order-q3-before-c10", "indeterminate",
		`RFC-0007 §8.1: the request's signature has alg "X" and its leaf is absent. Both are notes; Q3 comes first: INDETERMINATE E_UNSUPPORTED_ALG, the chain not resolved.`,
		inv(), r.base.withEnv(set(g.signReq(missing.Value(), "agent-a"), "signature.alg", S("X"))).bytes(),
		reqOf(missing.Value(), argsVerified).indet("E_UNSUPPORTED_ALG"))
	s = r.base
	s.stats = vals(g.status("alice", t10("08:00:00"), []string{r.sh.res.id}, nil))
	r.addAt("order-qt1-before-qt2", "indeterminate", t10("09:07:00"),
		"RFC-0007 QT: verified at expires_at (09:07:00Z) with the only status issued at 08:00:00Z, stale at that time (max_age 3600). QT1 notes first: INDETERMINATE E_REQUEST_EXPIRED, authority null.",
		inv(), s.bytes(), reqOf(r.p, argsVerified).owned(r.alice, resR1, resR2).indet("E_REQUEST_EXPIRED"))
	schemaBad := authority.SignDelegation(set(payload, "extra", S("x")), g.actors["alice"].sk)
	sigBad := g.signWithTag(agreement.TagConsent, payload, "alice")
	s = r.base
	s.dels = vals(schemaBad, sigBad)
	r.add("order-delegations-schema-first", "adversarial",
		"RFC-0007 §8.5: two copies of the leaf failing differently, an unknown member (D1) first and a wrong signature tag (D8) second. Each element runs D1–D9 in array order: INVALID E_SCHEMA.",
		inv(), s.bytes(), expReqInvalid("E_SCHEMA"))
	s.dels = vals(sigBad, schemaBad)
	r.add("order-delegations-signature-first", "adversarial",
		"RFC-0007 §8.5: order-delegations-schema-first with the two delegations in the other order: INVALID E_SIGNATURE.",
		inv(), s.bytes(), expReqInvalid("E_SIGNATURE"))
}

// ----------------------------------------------------------------------
// Limits and P1
// ----------------------------------------------------------------------

// nested returns n nested empty arrays (depth n).
func nested(n int) canonical.Value {
	v := canonical.Array()
	for i := 1; i < n; i++ {
		v = canonical.Array(v)
	}
	return v
}

func (r *reqBuilder) limitRules() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	l8, st8 := r.chainN(8, "eight", nil)
	q8 := r.leafReq(l8[7].id)
	s := r.with(q8)
	s.dels = envs(l8)
	s.stats = append([]canonical.Value{}, st8...)
	for i := 0; i < 29; i++ {
		s.stats = append(s.stats, g.status("alice", t10(fmt.Sprintf("08:%02d:00", 31+i)), nil, nil))
	}
	s.kes = kenvs(g.longChain(255)...)
	r.add("limit-8-32-256", "valid",
		"RFC-0007 §5.1, §5.3: the chain of chain-8-links (8 delegations), 32 statuses (its 3 statuses and 29 alice statuses with empty lists, issued at 08:31:00Z to 08:59:00Z) and 256 key events (alice-w's inception and 255 rotations, which no statement uses). VALID; identities [] (no did:warded is judged).",
		inv(), s.bytes(), reqOf(q8.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("fresh", ids(l8), times(rqNB, rqNB, rqNB, rqNB, rqNB, rqNB, rqNB, rqNB)))
	s = r.base
	s.kes = kenvs(g.incs["alice-w"])
	r.add("limit-depth-6-key-events", "valid",
		"RFC-0007 §5.3, RFC-0006 §2: the deepest legal warded/0.8 request bundle, depth 6 through key_events (bundle, key_events, envelope, payload, next, digests): the baseline plus alice-w's inception, which no statement uses. VALID, the baseline result.",
		inv(), s.bytes(), r.baseValid)
	deepArgs := func(depth int) canonical.Value {
		return canonical.Object(canonical.M("salt", S(rqSalt)), canonical.M("deep", nested(depth-1)))
	}
	a31 := deepArgs(31)
	q31 := r.req(func(q *request.Request) { q.Args = request.ArgsDigest(a31) })
	s = r.with(q31)
	s.args = vp(a31)
	r.add("limit-args-depth-31", "valid",
		"RFC-0007 §5.3, RFC-0006 §2: a disclosed arguments object of depth 31 (an object holding 30 nested arrays; the bundle reaches depth 32) with its matching digest. VALID, args verified.",
		inv(), s.bytes(), r.valid(q31.Value(), argsVerified))
	a32 := deepArgs(32)
	q32 := r.req(func(q *request.Request) { q.Args = request.ArgsDigest(a32) })
	s = r.with(q32)
	s.args = vp(a32)
	r.add("limit-args-depth-32", "invalid",
		"RFC-0007 §5.3, P1: a disclosed arguments object of depth 32 (the bundle reaches depth 33), with its matching digest. INVALID E_DEPTH.",
		inv(), s.bytes(), expReqInvalid("E_DEPTH"))

	vAgr := g.rqAgr("V", "alice", "bob", "", "").Value()
	vid := agreement.VersionID(vAgr)
	bL, bSt := r.one("alice", "bound", func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{vid}, []string{r.bob} })
	bq := r.req(func(q *request.Request) { q.Authority = bL.id; q.Agreement = vid })
	s = r.with(bq)
	s.dels, s.stats = vals(bL.env), vals(bSt)
	s.agr = vp(canonical.Object(canonical.M("spec", S("warded/0.9")), canonical.M("future", nested(31))))
	r.add("limit-agreement-depth-32", "adversarial",
		"RFC-0007 §5.3, P1: the bound baseline whose agreement member is a warded/0.9 object of depth 32 (the request bundle reaches depth 33). INVALID E_DEPTH, although the same element verified alone is INDETERMINATE E_UNSUPPORTED_SPEC.",
		inv(), s.bytes(), expReqInvalid("E_DEPTH"))
	bobW := g.did("bob-w")
	vbw := g.rqAgr("V alice bob-w", "alice", "bob-w", "", "").Value()
	vbwID := agreement.VersionID(vbw)
	wl, wst := r.one("alice", "bound bob-w", func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{vbwID}, []string{bobW} })
	wq := r.req(func(q *request.Request) { q.Authority = wl.id; q.Agreement = vbwID })
	s = r.with(wq)
	s.dels, s.stats = vals(wl.env), vals(wst)
	s.agr = vp(agreement.WithKeyEvents(g.fullBundle(vbw), kenvs(g.incs["bob-w"])))
	r.add("limit-agreement-deepest", "valid",
		"RFC-0007 §5.3, QA: the deepest legal RFC-0004 bundle (depth 6 through key_events) embedded as the agreement member (depth 7): an agreement between alice and bob-w with bob-w's inception in its key_events. VALID; the agreement summary equals the corresponding fields of the embedded bundle's standalone result {VALID, null, V, WITHIN_VALIDITY}.",
		inv(), s.bytes(), reqOf(wq.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("fresh", []string{wl.id}, times(rqNB)).
			bound(summary("VALID", "", vbwID, "WITHIN_VALIDITY")))

	b := r.base.bytes()
	r.add("p1-before-spec", "adversarial",
		"RFC-0007 P1 precedes QB1: a bundle declaring the unsupported spec warded/0.9 that contains 1e3 is E_NUMBER, not INDETERMINATE.",
		inv(), []byte(`{"spec":"warded/0.9","n":1e3}`), expReqInvalid("E_NUMBER"))
	r.add("p1-size", "invalid", "RFC-0007 P1, RFC-0006 §2.1 rule 1: the baseline bundle padded with whitespace to 1,048,577 bytes (E_SIZE).",
		inv(), append(append([]byte{}, b...), []byte(strings.Repeat(" ", canonical.MaxSize+1-len(b)))...), expReqInvalid("E_SIZE"))
	r.add("p1-utf8", "invalid", "RFC-0007 P1, RFC-0006 §2.1 rule 2: an FF byte inside the arguments text (E_UTF8).",
		inv(), replaceOnce(b, `"Hello Bob"`, "\"Hello\xffBob\""), expReqInvalid("E_UTF8"))
	r.add("p1-json", "invalid", "RFC-0007 P1, RFC-0006 §2.1 rule 3: a doubled comma (E_JSON).",
		inv(), replaceOnce(b, `"type": "warded.request-bundle",`, `"type": "warded.request-bundle",,`), expReqInvalid("E_JSON"))
	r.add("p1-string", "invalid", "RFC-0007 P1, RFC-0006 §2.1: a lone surrogate \\ud800 in the arguments text (E_STRING).",
		inv(), replaceOnce(b, `"Hello Bob"`, `"Hello \ud800Bob"`), expReqInvalid("E_STRING"))
	r.add("p1-duplicate-key", "invalid", "RFC-0007 P1, RFC-0006 §2.1: the bundle repeats its type member (E_DUPLICATE_KEY).",
		inv(), replaceOnce(b, `"type": "warded.request-bundle",`, "\"type\": \"warded.request-bundle\",\n  \"type\": \"warded.request-bundle\","), expReqInvalid("E_DUPLICATE_KEY"))
	r.add("p1-duplicate-key-in-args", "invalid", "RFC-0007 P1, RFC-0006 §2.1: the disclosed arguments object repeats its text member (E_DUPLICATE_KEY): arguments objects are bounded by P1 like any input.",
		inv(), replaceOnce(b, `"text": "Hello Bob"`, `"text": "Hello Bob", "text": "Hello Bob"`), expReqInvalid("E_DUPLICATE_KEY"))
}

// ----------------------------------------------------------------------
// Permutation twins
// ----------------------------------------------------------------------

func reversedVals(vs []canonical.Value) []canonical.Value {
	if vs == nil {
		return nil
	}
	out := make([]canonical.Value, len(vs))
	for i, v := range vs {
		out[len(vs)-1-i] = v
	}
	return out
}

func (r *reqBuilder) twins() {
	for _, name := range []string{"valid-two-link", "warded-owner-soft-rotation", "bound-independence-request-only", "chain-8-links"} {
		k, ok := r.kept[name]
		if !ok {
			panic("vectorgen: no kept vector " + name)
		}
		category := ""
		for _, v := range r.vs {
			if v.name == name {
				category = v.category
			}
		}
		s := k.s
		s.dels, s.stats, s.kes = reversedVals(s.dels), reversedVals(s.stats), reversedVals(s.kes)
		r.add("twin-"+name, category,
			"RFC-0007 §5.1 (permutation twin): the bundle of "+name+" with delegations, revocations and key_events each in reverse order. The order of elements affects only which error or note is reported first: an identical result.",
			nil, s.bytes(), k.exp)
	}
}
