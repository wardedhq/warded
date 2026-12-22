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
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Fixed M2 times and parameters.
const (
	dNB    = "2026-12-08T00:00:00Z" // default delegation not_before
	dNA    = "2027-01-08T00:00:00Z" // default delegation not_after
	dNA24h = "2026-12-09T00:00:00Z" // dNB + 86400 s, for check=none links
	stAt   = "2026-12-08T09:00:00Z" // default status issued_at (fresh at verifyAt)
	dayAge = 86400                  // default max_age
)

// fixedRootID is the delegation_id of the baseline root delegation, written
// here literally so that any change to the warded/v1/delegation-id hashing
// or to canonicalization breaks the generator (and the fixed-id vector).
const fixedRootID = "sha256:d2c11636968a7e487cb58728e944e587ccbb9e75087e3f76512e6b4e55086312"

// link is one signed delegation and its identifier.
type link struct {
	d   authority.Delegation
	id  string
	env canonical.Value
}

// dbase returns the default delegation from issuer to audience (test
// identity names): agreement.consent for resource-owner, counterparties
// [bob], delegate 0, the default window, check=status with max_age 86400.
//
// Since warded/0.3, every root must carry agreements or counterparties
// (RFC-0003 §4.1). The default is counterparties [bob]: in the reference
// two-party agreement Bob is the only participant other than Alice, so the
// caveat holds whatever the agreement content (unlike agreements, which
// would pin one agreement_id), and every link below a root keeps it, as
// attenuation requires (§7.4). Delegations whose principal is Bob set
// counterparties [alice] instead.
func (g *gen) dbase(issuer, audience, label string) authority.Delegation {
	return authority.Delegation{
		Issuer: g.did(issuer), Audience: g.did(audience), Nonce: nonce("delegation " + label),
		Actions: []string{authority.ActionConsent}, Roles: []string{"resource-owner"},
		Counterparties: []string{g.did("bob")},
		Delegate:       0, NotBefore: dNB, NotAfter: dNA, Check: authority.CheckStatus, MaxAge: dayAge,
	}
}

// link signs d with its issuer's key (a test identity).
func (g *gen) link(d authority.Delegation) link {
	p := d.Value()
	return link{d: d, id: authority.DelegationID(p), env: authority.SignDelegation(p, g.byDID[d.Issuer].sk)}
}

// chain signs ds in order, setting each link's parent to the previous id.
func (g *gen) chain(ds ...authority.Delegation) []link {
	var out []link
	for i, d := range ds {
		if i > 0 {
			d.Parent = out[i-1].id
		}
		out = append(out, g.link(d))
	}
	return out
}

func ids(ls []link) []string {
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = l.id
	}
	return out
}

func envs(ls []link) []canonical.Value {
	out := make([]canonical.Value, len(ls))
	for i, l := range ls {
		out[i] = l.env
	}
	return out
}

// status is a signed revocation status of a test identity.
func (g *gen) status(issuer, issuedAt string, active, revoked []string) canonical.Value {
	p := authority.Status{Issuer: g.did(issuer), IssuedAt: issuedAt, Active: active, Revoked: revoked}.Value()
	return authority.SignStatus(p, g.actors[issuer].sk)
}

// dconsent is a delegated consent of participant in role, signed by
// signer under the chain whose leaf is leafID.
func (g *gen) dconsent(agr canonical.Value, participant, role, signer, leafID string) canonical.Value {
	return agreement.Sign(g.dpayload(agr, participant, role, signer, leafID), g.actors[signer].sk)
}

func (g *gen) dpayload(agr canonical.Value, participant, role, signer, leafID string) canonical.Value {
	c := agreement.NewConsent(agr, g.did(participant), role, g.actors[signer].signedAt)
	c.Authority = leafID
	return c.Value()
}

// fillerID is a hashref that identifies no delegation of any vector.
func fillerID(label string) string {
	h := sha256.Sum256([]byte("warded test vector filler id: " + label))
	return "sha256:" + hex.EncodeToString(h[:])
}

func fillers(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fillerID(fmt.Sprintf("%s %d", prefix, i))
	}
	return out
}

func bw(agr canonical.Value, consents, dels, stats []canonical.Value) []byte {
	return pretty(agreement.BundleWith(agr, consents, dels, stats))
}

func vals(v ...canonical.Value) []canonical.Value { return v }

func times(ts ...string) []*string {
	out := make([]*string, len(ts))
	for i, t := range ts {
		if t != "" {
			out[i] = ptr(t)
		}
	}
	return out
}

// reordered returns a copy of an envelope whose payload members are in
// reverse order (same canonical form, same identifier, same signature).
func reordered(env canonical.Value) canonical.Value {
	c := env.Clone()
	for i := range c.Members {
		if c.Members[i].Name == "payload" {
			m := c.Members[i].Value.Members
			for a, b := 0, len(m)-1; a < b; a, b = a+1, b-1 {
				m[a], m[b] = m[b], m[a]
			}
		}
	}
	return c
}

// m2Vectors returns the M2 verification vectors (testvectors/README.md,
// "Required coverage for M2"). Every expected result is written by hand
// from RFC-0003 §8–§10 and RFC-0004 §8–§9; only identifiers are computed.
//
// It returns the vectors in four parts: those numbered before the M4
// vectors, those added by warded/0.6 (the warded/0.5 variants of the
// version-shift rules), those added by warded/0.7 (the warded/0.6
// variants) and those added by warded/0.8 (the warded/0.7 variants),
// which agreementVectors appends after every earlier vector.
func (g *gen) m2Vectors() ([]agrVector, []agrVector, []agrVector, []agrVector) {
	var vs []agrVector
	addAt := func(name, category, at, desc string, inv []string, bundle []byte, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, invariants: inv, at: at, bundle: bundle, exp: exp})
	}
	add := func(name, category, desc string, inv []string, bundle []byte, exp expected) {
		addAt(name, category, verifyAt, desc, inv, bundle, exp)
	}
	inv := func(ids ...string) []string { return ids }

	alice, bob, agentA, agentB := g.did("alice"), g.did("bob"), g.did("agent-a"), g.did("agent-b")

	tp := g.twoParty().Value()
	tpID := agreement.VersionID(tp)
	aliceC := g.consent(tp, "alice", "resource-owner")
	bobC := g.consent(tp, "bob", "counterparty")
	mvp := g.mvp().Value()
	mvpID := agreement.VersionID(mvp)

	// Baseline: Alice's consent is delegated to agent-a by one root link
	// (check=status, max_age 86400) with a fresh Alice status; Bob signs
	// himself.
	rootD := g.dbase("alice", "agent-a", "root")
	root := g.link(rootD)
	if root.id != fixedRootID {
		panic("vectorgen: baseline delegation_id changed: " + root.id)
	}
	aliceSt := g.status("alice", stAt, []string{root.id}, nil)
	aliceD := g.dconsent(tp, "alice", "resource-owner", "agent-a", root.id)
	baseline := bw(tp, vals(aliceD, bobC), vals(root.env), vals(aliceSt))
	baseEntry := authEntry{Participant: alice, Signer: agentA, Chain: []string{root.id}, StatusTimes: times(stAt)}
	validFresh := withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh", baseEntry)
	aliceMissing := func(code string) expected { return expIndet(code, tpID, []string{alice}) }
	// acceptedIndet is INDETERMINATE with every consent counted (RFC-0004
	// §8.8): state ACCEPTED, missing [], window null.
	acceptedIndet := func(code, dr string, entries ...authEntry) expected {
		e := expected{Verdict: "INDETERMINATE", Error: ptr(code), AgreementID: ptr(tpID), VersionID: ptr(tpID),
			Lineage: []string{}, DependsOn: []depEntry{}, State: ptr("ACCEPTED"), MissingConsents: []string{},
			KeyRevocation: keyRevocation, Identities: []idReport{}, KeyBasis: []basisEntry{},
			DependencyCheck: dependencyCheck, Supersession: supersession}
		return withAuth(e, dr, entries...)
	}

	// oneLink is the baseline with the root delegation modified by mod and
	// the statuses built by sts from the new root id.
	oneLink := func(mod func(*authority.Delegation), sts func(id string) []canonical.Value) (link, []byte) {
		d := g.dbase("alice", "agent-a", "root")
		if mod != nil {
			mod(&d)
		}
		l := g.link(d)
		return l, bw(tp, vals(g.dconsent(tp, "alice", "resource-owner", "agent-a", l.id), bobC), vals(l.env), sts(l.id))
	}
	aliceAt := func(issuedAt string) func(string) []canonical.Value {
		return func(id string) []canonical.Value { return vals(g.status("alice", issuedAt, []string{id}, nil)) }
	}
	noStatus := func(string) []canonical.Value { return nil }
	entry1 := func(id, t string) authEntry {
		return authEntry{Participant: alice, Signer: agentA, Chain: []string{id}, StatusTimes: times(t)}
	}

	// twoLink is alice -> agent-a -> agent-b, agent-b signing Alice's
	// consent; modR and modL modify the root and the leaf; sts builds the
	// statuses from the two links.
	twoLink := func(modR, modL func(*authority.Delegation), sts func(r, l link) []canonical.Value) ([]link, []byte) {
		r := g.dbase("alice", "agent-a", "two-root")
		r.Delegate = 1
		l := g.dbase("agent-a", "agent-b", "two-leaf")
		if modR != nil {
			modR(&r)
		}
		if modL != nil {
			modL(&l)
		}
		ch := g.chain(r, l)
		c := g.dconsent(tp, "alice", "resource-owner", "agent-b", ch[1].id)
		return ch, bw(tp, vals(c, bobC), envs(ch), sts(ch[0], ch[1]))
	}
	bothFresh := func(r, l link) []canonical.Value {
		return vals(g.status("alice", stAt, []string{r.id}, nil), g.status("agent-a", stAt, []string{l.id}, nil))
	}
	checkNone24h := func(d *authority.Delegation) { d.Check, d.NotAfter = authority.CheckNone, dNA24h }

	// ------------------------------------------------------------------
	// Valid baselines
	// ------------------------------------------------------------------
	add("dlg-valid-one-link-status", "valid",
		"RFC-0003 §10, RFC-0004 C10-C15: Alice's consent is signed by agent-a under a one-link chain (check=status, max_age 86400) with a fresh Alice status issued at 09:00; Bob signs himself. delegation_revocation \"fresh\", one authority entry.",
		inv("NEG-003", "NEG-010"), baseline, validFresh)

	noneLink, noneBundle := oneLink(checkNone24h, noStatus)
	add("dlg-valid-one-link-check-none", "valid",
		"RFC-0003 §4.1, §9: a check=none root with a window of exactly 86400 s (D3 cap) and no status counts; delegation_revocation \"unchecked\", status_times [null].",
		inv("NEG-010"), noneBundle, withAuth(expValid(tpID, "WITHIN_VALIDITY"), "unchecked",
			authEntry{Participant: alice, Signer: agentA, Chain: []string{noneLink.id}, StatusTimes: times("")}))

	mixed, mixedBundle := twoLink(nil, checkNone24h, func(r, l link) []canonical.Value {
		return vals(g.status("alice", stAt, []string{r.id}, nil))
	})
	add("dlg-valid-two-link-mixed", "valid",
		"RFC-0003 §7.7, §10: chain alice -> agent-a -> agent-b, agent-b signs; check=status root (fresh) and check=none leaf (24 h window inside the root's). delegation_revocation \"unchecked\", status_times [09:00, null].",
		inv("NEG-003", "NEG-005", "NEG-010"), mixedBundle, withAuth(expValid(tpID, "WITHIN_VALIDITY"), "unchecked",
			authEntry{Participant: alice, Signer: agentB, Chain: ids(mixed), StatusTimes: times(stAt, "")}))

	bobRootD := g.dbase("bob", "agent-b", "bob-root")
	bobRootD.Roles, bobRootD.Counterparties = []string{"counterparty"}, []string{alice}
	bobRoot := g.link(bobRootD)
	bobD := g.dconsent(tp, "bob", "counterparty", "agent-b", bobRoot.id)
	bobSt := g.status("bob", stAt, []string{bobRoot.id}, nil)
	bobEntry := authEntry{Participant: bob, Signer: agentB, Chain: []string{bobRoot.id}, StatusTimes: times(stAt)}
	add("dlg-valid-two-delegated-reverse-order", "valid",
		"RFC-0004 §9.3: Bob's consent (via agent-b) precedes Alice's (via agent-a) in consents; authority entries are ordered by participants (Alice, Bob), not by consent order.",
		inv("NEG-003"), bw(tp, vals(bobD, aliceD), vals(bobRoot.env, root.env), vals(bobSt, aliceSt)),
		withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh", baseEntry, bobEntry))

	add("dlg-valid-unused-objects", "valid",
		"RFC-0004 §8.5-§8.6: a valid delegation and a valid status that no consent uses are fully validated and have no effect; only self-signed consents, delegation_revocation \"none\", authority [].",
		inv(), bw(tp, vals(aliceC, bobC), vals(root.env), vals(aliceSt)), expValid(tpID, "WITHIN_VALIDITY"))
	add("dlg-valid-empty-members", "valid",
		"RFC-0004 §7, B2: delegations [] and revocations [] with self-signed consents; same expected result as the bundle without these members.",
		inv(), bw(tp, vals(aliceC, bobC), nil, nil), expValid(tpID, "WITHIN_VALIDITY"))
	add("dlg-valid-absent-members", "valid",
		"RFC-0004 §7, B2: delegations and revocations absent (equivalent to []) with self-signed consents; same expected result as the bundle with both members [].",
		inv(), pretty(agreement.Bundle(tp, aliceC, bobC)), expValid(tpID, "WITHIN_VALIDITY"))

	add("dlg-status-times-greatest", "valid",
		"RFC-0003 §10.3: four Alice statuses list the root as active, issued at 08:00, 10:00, 09:30 and 13:00; at 12:00 the first three are fresh (13:00 > at is not) and status_times is the greatest, 10:00.",
		inv("NEG-010", "AN-007"), bw(tp, vals(aliceD, bobC), vals(root.env), vals(
			g.status("alice", "2026-12-08T08:00:00Z", []string{root.id}, nil),
			g.status("alice", "2026-12-08T10:00:00Z", []string{root.id}, nil),
			g.status("alice", "2026-12-08T09:30:00Z", []string{root.id}, nil),
			g.status("alice", "2026-12-08T13:00:00Z", []string{root.id}, nil))),
		withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh", entry1(root.id, "2026-12-08T10:00:00Z")))

	add("dlg-fixed-delegation-id", "valid",
		fmt.Sprintf("RFC-0003 §6, RFC-0006 §5: the baseline root delegation payload, canonical form %s, has delegation_id = hashref(\"warded/v1/delegation-id\", payload) = %s, which is expected.authority[0].chain[0].",
			canonical.Encode(rootD.Value()), fixedRootID),
		inv(), baseline, validFresh)

	// ------------------------------------------------------------------
	// Integer time arithmetic (RFC-0006 §4.2, RFC-0003 §9)
	// ------------------------------------------------------------------
	fresh := func(name, desc, at string, mod func(*authority.Delegation), issuedAt, window string) {
		l, b := oneLink(mod, aliceAt(issuedAt))
		addAt(name, "valid", at, desc, inv("NEG-010"), b, withAuth(expValid(tpID, window), "fresh", entry1(l.id, issuedAt)))
	}
	stale := func(name, desc, at string, mod func(*authority.Delegation), issuedAt string) {
		_, b := oneLink(mod, aliceAt(issuedAt))
		addAt(name, "indeterminate", at, desc, inv("NEG-010"), b, aliceMissing("E_REVOCATION_STALE"))
	}
	fresh("dlg-fresh-at-max-age-bound", "RFC-0003 §9 condition 4: status issued_at = at - max_age (2026-12-07T12:00:00Z, max_age 86400); the lower bound is inclusive, fresh.",
		verifyAt, nil, "2026-12-07T12:00:00Z", "WITHIN_VALIDITY")
	stale("dlg-stale-one-second-before-bound", "RFC-0003 §9 condition 4: status issued_at = at - max_age - 1 s; not fresh, E_REVOCATION_STALE (then E_CONSENT_MISSING); Alice is missing.",
		verifyAt, nil, "2026-12-07T11:59:59Z")
	fresh("dlg-fresh-issued-at-equals-at", "RFC-0003 §9 condition 3: status issued_at = at; the upper bound is inclusive, fresh.",
		verifyAt, nil, verifyAt, "WITHIN_VALIDITY")
	stale("dlg-stale-issued-after-at", "RFC-0003 §9 condition 3: status issued_at = at + 1 s is a future declaration and does not make the link fresh (E_REVOCATION_STALE).",
		verifyAt, nil, "2026-12-08T12:00:01Z")
	fresh("dlg-fresh-year-0001", "RFC-0006 §4.2, RFC-0003 §9: link window 0001-01-01T00:00:00Z..0001-01-02T00:00:00Z, status issued_at 0001-01-01T00:00:00Z, at 0001-01-01T00:01:00Z; secs(at) - max_age = 60 - 86400 is negative and compared as a signed integer, fresh. The agreement window is BEFORE_VALIDITY.",
		"0001-01-01T00:01:00Z", func(d *authority.Delegation) {
			d.NotBefore, d.NotAfter = "0001-01-01T00:00:00Z", "0001-01-02T00:00:00Z"
		}, "0001-01-01T00:00:00Z", "BEFORE_VALIDITY")
	fresh("dlg-fresh-year-9999", "RFC-0006 §4.2: link window 9999-12-30T00:00:00Z..9999-12-31T23:59:59Z, status issued_at 9999-12-31T00:00:00Z, at 9999-12-31T12:00:00Z (secs near 3.155e11, below 2^53), fresh. The agreement window is AFTER_VALIDITY.",
		"9999-12-31T12:00:00Z", func(d *authority.Delegation) {
			d.NotBefore, d.NotAfter = "9999-12-30T00:00:00Z", "9999-12-31T23:59:59Z"
		}, "9999-12-31T00:00:00Z", "AFTER_VALIDITY")
	maxAge := func(n int64) func(*authority.Delegation) { return func(d *authority.Delegation) { d.MaxAge = n } }
	fresh("dlg-fresh-max-age-60-bound", "RFC-0003 §4.1, §9: max_age 60 (the minimum) with status issued_at = at - 60 s; fresh.",
		verifyAt, maxAge(60), "2026-12-08T11:59:00Z", "WITHIN_VALIDITY")
	stale("dlg-stale-max-age-60-beyond", "RFC-0003 §9: max_age 60 with status issued_at = at - 61 s; E_REVOCATION_STALE.",
		verifyAt, maxAge(60), "2026-12-08T11:58:59Z")
	fresh("dlg-fresh-max-age-31536000-bound", "RFC-0003 §4.1, §9: max_age 31536000 (the maximum, 365 days) with status issued_at 2025-12-08T12:00:00Z = at - 31536000 s (no 29 February in between); fresh.",
		verifyAt, maxAge(31536000), "2025-12-08T12:00:00Z", "WITHIN_VALIDITY")
	stale("dlg-stale-max-age-31536000-beyond", "RFC-0003 §9: max_age 31536000 with status issued_at one second earlier than at - max_age; E_REVOCATION_STALE.",
		verifyAt, maxAge(31536000), "2025-12-08T11:59:59Z")
	for _, n := range []int64{59, 31536001} {
		_, b := oneLink(maxAge(n), aliceAt(stAt))
		add(fmt.Sprintf("dlg-schema-max-age-%d", n), "invalid",
			fmt.Sprintf("RFC-0003 §4.1, RFC-0004 D1: max_age %d is outside 60..31536000 (E_SCHEMA).", n), inv(), b, expInvalid("E_SCHEMA"))
	}
	noneWindow := func(name, desc, at, nb, na string, ok bool) {
		l, b := oneLink(func(d *authority.Delegation) { d.Check, d.NotBefore, d.NotAfter = authority.CheckNone, nb, na }, noStatus)
		if ok {
			addAt(name, "valid", at, desc, inv("NEG-010"), b, withAuth(expValid(tpID, "AFTER_VALIDITY"), "unchecked",
				authEntry{Participant: alice, Signer: agentA, Chain: []string{l.id}, StatusTimes: times("")}))
			return
		}
		addAt(name, "invalid", at, desc, inv("NEG-010"), b, expInvalid("E_VALIDITY"))
	}
	noneWindow("dlg-check-none-leap-day-86400", "RFC-0006 §4.2, RFC-0004 D3: check=none window 2028-02-29T00:00:00Z..2028-03-01T00:00:00Z is exactly 86400 s (2028 is a leap year); VALID at 2028-02-29T12:00:00Z (agreement AFTER_VALIDITY).",
		"2028-02-29T12:00:00Z", "2028-02-29T00:00:00Z", "2028-03-01T00:00:00Z", true)
	noneWindow("dlg-check-none-leap-day-86401", "RFC-0006 §4.2, RFC-0004 D3: check=none window 2028-02-29T00:00:00Z..2028-03-01T00:00:01Z is 86401 s (E_VALIDITY).",
		"2028-02-29T12:00:00Z", "2028-02-29T00:00:00Z", "2028-03-01T00:00:01Z", false)
	noneWindow("dlg-check-none-2100-86400", "RFC-0006 §4.2, RFC-0004 D3: check=none window 2100-02-28T00:00:00Z..2100-03-01T00:00:00Z is exactly 86400 s (2100 is not a leap year); VALID at 2100-02-28T12:00:00Z (agreement AFTER_VALIDITY).",
		"2100-02-28T12:00:00Z", "2100-02-28T00:00:00Z", "2100-03-01T00:00:00Z", true)
	noneWindow("dlg-check-none-2100-86401", "RFC-0006 §4.2, RFC-0004 D3: check=none window 2100-02-28T00:00:00Z..2100-03-01T00:00:01Z is 86401 s (E_VALIDITY).",
		"2100-02-28T12:00:00Z", "2100-02-28T00:00:00Z", "2100-03-01T00:00:01Z", false)

	// ------------------------------------------------------------------
	// Validity bounds (C15, D3)
	// ------------------------------------------------------------------
	nbAt := func(d *authority.Delegation) { d.NotBefore = verifyAt }
	l, b := oneLink(nbAt, aliceAt(stAt))
	add("dlg-at-equals-not-before", "valid",
		"RFC-0003 §4.1, C15.1: the link's not_before equals at (inclusive); VALID.",
		inv(), b, withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh", entry1(l.id, stAt)))
	addAt("dlg-not-yet-valid", "indeterminate", "2026-12-08T11:59:59Z",
		"RFC-0003 C15.1: the same bundle one second before the link's not_before; E_AUTHORITY_NOT_YET_VALID (a note, not INVALID).",
		inv("AN-007"), b, aliceMissing("E_AUTHORITY_NOT_YET_VALID"))
	_, b = oneLink(func(d *authority.Delegation) { d.NotAfter = verifyAt }, aliceAt(stAt))
	add("dlg-expired-at-not-after", "indeterminate",
		"RFC-0003 §4.1, C15.1: the link's not_after equals at (exclusive); E_AUTHORITY_EXPIRED.",
		inv(), b, aliceMissing("E_AUTHORITY_EXPIRED"))
	_, b = oneLink(func(d *authority.Delegation) { d.Check, d.NotAfter = authority.CheckNone, "2026-12-09T00:00:01Z" }, noStatus)
	add("dlg-check-none-86401", "invalid",
		"RFC-0004 D3: a check=none link with a window of 86401 s (one second above the cap) is E_VALIDITY.",
		inv("NEG-010"), b, expInvalid("E_VALIDITY"))
	_, b = oneLink(func(d *authority.Delegation) { d.NotAfter = d.NotBefore }, aliceAt(stAt))
	add("dlg-validity-equal-bounds", "invalid",
		"RFC-0004 D3: delegation not_before = not_after (must be strictly before), E_VALIDITY.",
		inv(), b, expInvalid("E_VALIDITY"))

	// ------------------------------------------------------------------
	// Chain length (C10)
	// ------------------------------------------------------------------
	longDs := func(n int, label string) ([]authority.Delegation, string) {
		var ds []authority.Delegation
		issuer := "alice"
		for k := 1; k <= n; k++ {
			aud := "agent-a"
			if k%2 == 0 {
				aud = "agent-b"
			}
			d := g.dbase(issuer, aud, fmt.Sprintf("%s-%d", label, k))
			d.Delegate = max(0, int64(8-k))
			ds = append(ds, d)
			issuer = aud
		}
		return ds, issuer
	}
	long := func(n int) ([]link, string) {
		ds, signer := longDs(n, "long")
		return g.chain(ds...), signer
	}
	longStatuses := func(ch []link) []canonical.Value {
		byIssuer := map[string][]string{}
		for _, l := range ch {
			name := g.byDID[l.d.Issuer].name
			byIssuer[name] = append(byIssuer[name], l.id)
		}
		var out []canonical.Value
		for _, name := range []string{"alice", "agent-a", "agent-b"} {
			out = append(out, g.status(name, stAt, byIssuer[name], nil))
		}
		return out
	}
	ch8, signer8 := long(8)
	add("dlg-chain-8-links", "valid",
		"RFC-0003 §2, C10: an 8-link chain alice -> agent-a -> agent-b -> agent-a ... (delegate 7 down to 0, every link check=status, fresh statuses from alice, agent-a and agent-b); agent-b signs. VALID with an 8-element chain.",
		inv("NEG-003", "NEG-005"), bw(tp, vals(g.dconsent(tp, "alice", "resource-owner", signer8, ch8[7].id), bobC), envs(ch8), longStatuses(ch8)),
		withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh",
			authEntry{Participant: alice, Signer: g.did(signer8), Chain: ids(ch8), StatusTimes: times(stAt, stAt, stAt, stAt, stAt, stAt, stAt, stAt)}))
	ch9, signer9 := long(9)
	c9 := g.dconsent(tp, "alice", "resource-owner", signer9, ch9[8].id)
	add("dlg-chain-9-links", "adversarial",
		"RFC-0003 C10 step 5: a 9-link chain, all present; the 8th link collected (counting from the leaf) still has a parent, E_AUTHORITY_CHAIN (before C12 would see the depth violation).",
		inv("NEG-005"), bw(tp, vals(c9, bobC), envs(ch9), longStatuses(ch9)), expInvalid("E_AUTHORITY_CHAIN"))
	add("dlg-chain-9-links-root-missing", "adversarial",
		"RFC-0003 C10 step 5: the same 9-link chain with the root missing from the bundle; the 8th link collected has a parent, so E_AUTHORITY_CHAIN without looking it up (not E_AUTHORITY_MISSING).",
		inv("NEG-005"), bw(tp, vals(c9, bobC), envs(ch9[1:]), longStatuses(ch9)), expInvalid("E_AUTHORITY_CHAIN"))

	// A 9-link chain whose missing root is agent-b -> alice: the 8 links
	// below it form a well-shaped, attenuating, fresh chain rooted at
	// Alice, so a verifier that stops after 8 links without rule C10
	// step 5 would count the consent.
	truncDs, truncSigner := longDs(8, "trunc")
	topD := g.dbase("agent-b", "alice", "trunc-top")
	topD.Delegate = 7
	trunc := g.chain(append([]authority.Delegation{topD}, truncDs...)...)
	add("dlg-chain-9-links-root-missing-truncation", "adversarial",
		"RFC-0003 C10 step 5: a 9-link chain agent-b -> alice -> agent-a -> ... whose top link (issued by agent-b to Alice) is missing; the 8 links below it alone would be a valid chain rooted at Alice with fresh statuses, but the 8th link collected still has a parent: E_AUTHORITY_CHAIN (truncating to 8 links would wrongly count the consent).",
		inv("NEG-003", "NEG-005"), bw(tp, vals(g.dconsent(tp, "alice", "resource-owner", truncSigner, trunc[8].id), bobC), envs(trunc[1:]), longStatuses(trunc[1:])),
		expInvalid("E_AUTHORITY_CHAIN"))

	// ------------------------------------------------------------------
	// Ordering conflicts
	// ------------------------------------------------------------------
	ghost := g.link(g.dbase("alice", "agent-a", "ghost"))
	badSig := set(g.dconsent(tp, "alice", "resource-owner", "agent-a", ghost.id), "payload.signed_at", S("2026-12-08T11:11:11Z"))
	add("dlg-order-missing-link-bad-signature", "adversarial",
		"RFC-0004 C9 precedes C10: the consent's authority names a delegation absent from the bundle and its payload was modified after signing; E_SIGNATURE (INVALID beats the C10 note).",
		inv("NEG-009"), bw(tp, vals(badSig, bobC), nil, vals(aliceSt)), expInvalid("E_SIGNATURE"))

	m1 := g.dbase("alice", "agent-a", "amp-1")
	m1.Delegate = 2
	m2 := g.dbase("agent-a", "agent-b", "amp-2")
	m2.Delegate = 1
	m3 := g.dbase("agent-b", "agent-a", "amp-3")
	m3.Actions = []string{authority.ActionConsent, "agreement.amend"}
	amp := g.chain(m1, m2, m3)
	add("dlg-order-missing-before-amplification", "indeterminate",
		"RFC-0003 §10.4, C10: chain alice -> agent-a -> agent-b -> agent-a whose leaf amplifies its parent (extra action); the root is missing from the bundle. C10 stops first: E_AUTHORITY_MISSING, not E_AMPLIFICATION.",
		inv(), bw(tp, vals(g.dconsent(tp, "alice", "resource-owner", "agent-a", amp[2].id), bobC), envs(amp[1:]), vals(
			g.status("agent-a", stAt, []string{amp[1].id}, nil), g.status("agent-b", stAt, []string{amp[2].id}, nil))),
		aliceMissing("E_AUTHORITY_MISSING"))

	_, b = oneLink(func(d *authority.Delegation) { d.NotAfter = verifyAt }, func(id string) []canonical.Value {
		return vals(g.status("alice", stAt, nil, []string{id}))
	})
	add("dlg-order-revoked-and-expired", "adversarial",
		"RFC-0003 C14 precedes C15: the link is revoked by Alice and also expired at at (not_after = at); E_REVOKED.",
		inv("NEG-010"), b, expInvalid("E_REVOKED"))
	_, b = twoLink(nil, nil, func(r, l link) []canonical.Value {
		return vals(g.status("alice", stAt, nil, []string{r.id}))
	})
	add("dlg-order-stale-and-revoked", "adversarial",
		"RFC-0003 C14 precedes C15: two-link chain whose root is revoked by Alice and whose leaf (check=status) has no status at all (stale); E_REVOKED.",
		inv("NEG-010"), b, expInvalid("E_REVOKED"))

	scopeD := g.dbase("alice", "agent-a", "two-consents-alice")
	scopeD.Roles = []string{"owner"}
	scopeL := g.link(scopeD)
	ampR := g.dbase("bob", "agent-b", "two-consents-bob-root")
	ampR.Roles, ampR.Delegate, ampR.Counterparties = []string{"counterparty"}, 1, []string{alice}
	ampL := g.dbase("agent-b", "agent-a", "two-consents-bob-leaf")
	ampL.Roles, ampL.Counterparties = []string{"counterparty", "resource-owner"}, []string{alice}
	ampCh := g.chain(ampR, ampL)
	aliceScope := g.dconsent(tp, "alice", "resource-owner", "agent-a", scopeL.id)
	bobAmp := g.dconsent(tp, "bob", "counterparty", "agent-a", ampCh[1].id)
	twoDels := append(vals(scopeL.env), envs(ampCh)...)
	twoSts := vals(g.status("alice", stAt, []string{scopeL.id}, nil), g.status("bob", stAt, []string{ampCh[0].id}, nil),
		g.status("agent-b", stAt, []string{ampCh[1].id}, nil))
	add("dlg-order-scope-then-amplification", "adversarial",
		"RFC-0004 §8.7: Alice's delegated consent fails C13 (role not in the leaf roles, E_SCOPE) and Bob's fails C12 (child role not in parent, E_AMPLIFICATION); Alice's comes first in consents, so E_SCOPE.",
		inv("NEG-005"), bw(tp, vals(aliceScope, bobAmp), twoDels, twoSts), expInvalid("E_SCOPE"))
	add("dlg-order-amplification-then-scope", "adversarial",
		"RFC-0004 §8.7: the same two consents in the other array order; Bob's comes first, so E_AMPLIFICATION.",
		inv("NEG-005"), bw(tp, vals(bobAmp, aliceScope), twoDels, twoSts), expInvalid("E_AMPLIFICATION"))

	_, revokedRoot := oneLink(nil, func(id string) []canonical.Value {
		return vals(g.status("alice", "2026-12-08T10:00:00Z", nil, []string{id}))
	})
	add("dlg-revoked-root", "adversarial",
		"RFC-0003 §8, C14: the only status, from Alice, lists the root in revoked; E_REVOKED (INVALID).",
		inv("NEG-010"), revokedRoot, expInvalid("E_REVOKED"))
	addAt("dlg-revoked-root-other-time", "adversarial", "2031-01-01T00:00:00Z",
		"RFC-0004 §8.1, §9.1: the same revoked bundle verified at 2031-01-01T00:00:00Z (link expired, status stale) gives the identical INVALID result: INVALID never depends on at.",
		inv("NEG-010"), revokedRoot, expInvalid("E_REVOKED"))

	// ------------------------------------------------------------------
	// Revocation and freshness (RFC-0003 §8-§9)
	// ------------------------------------------------------------------
	revokingSt := g.status("alice", "2026-12-08T10:00:00Z", nil, []string{root.id})
	add("dlg-revoked-root-revoking-first", "adversarial",
		"RFC-0003 §8 union: the revoking Alice status (10:00) is listed before an older Alice status (09:00) that lists the root as active; E_REVOKED.",
		inv("NEG-010"), bw(tp, vals(aliceD, bobC), vals(root.env), vals(revokingSt, aliceSt)), expInvalid("E_REVOKED"))
	add("dlg-revoked-root-revoking-last", "adversarial",
		"RFC-0003 §8 union: the same two statuses in the other order; E_REVOKED (order-independent).",
		inv("NEG-010"), bw(tp, vals(aliceD, bobC), vals(root.env), vals(aliceSt, revokingSt)), expInvalid("E_REVOKED"))

	i1 := g.dbase("alice", "agent-a", "mid-1")
	i1.Delegate = 2
	i2 := g.dbase("agent-a", "agent-b", "mid-2")
	i2.Delegate = 1
	i3 := g.dbase("agent-b", "agent-a", "mid-3")
	mid := g.chain(i1, i2, i3)
	midConsent := g.dconsent(tp, "alice", "resource-owner", "agent-a", mid[2].id)
	add("dlg-revoked-intermediate", "adversarial",
		"RFC-0003 §8, C14: chain alice -> agent-a -> agent-b -> agent-a; the intermediate link (issued by agent-a) is listed in revoked by agent-a; E_REVOKED.",
		inv("NEG-010"), bw(tp, vals(midConsent, bobC), envs(mid), vals(
			g.status("alice", stAt, []string{mid[0].id}, nil),
			g.status("agent-a", stAt, nil, []string{mid[1].id}),
			g.status("agent-b", stAt, []string{mid[2].id}, nil))), expInvalid("E_REVOKED"))

	add("dlg-revoked-by-other-issuer", "valid",
		"RFC-0003 §8: Charlie's usable status lists the root (issued by Alice) in revoked; only a link's issuer can revoke it, so no effect; VALID.",
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env), vals(aliceSt, g.status("charlie", stAt, nil, []string{root.id}))), validFresh)

	add("dlg-r1-attack-omitted-revocation", "indeterminate",
		"RFC-0003 §9 (R1): the revoking status is withheld; a later Alice status (11:00) omits the root from both lists, and the only status listing it as active (2026-12-01) is older than max_age. The link is not in any fresh active list: E_REVOCATION_STALE.",
		inv("NEG-010"), bw(tp, vals(aliceD, bobC), vals(root.env), vals(
			g.status("alice", "2026-12-01T09:00:00Z", []string{root.id}, nil),
			g.status("alice", "2026-12-08T11:00:00Z", []string{fillerID("r1 other")}, nil))), aliceMissing("E_REVOCATION_STALE"))

	bothLists := authority.SignStatus(authority.Status{Issuer: alice, IssuedAt: stAt, Active: []string{root.id}, Revoked: []string{root.id}}.Value(), g.actors["alice"].sk)
	add("dlg-status-active-and-revoked", "invalid",
		"RFC-0003 §5.1, RFC-0004 S1: one status lists the root id in both active and revoked (E_SCHEMA).",
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env), vals(bothLists)), expInvalid("E_SCHEMA"))
	add("dlg-duplicate-status", "adversarial",
		"RFC-0004 S3: the baseline status appears twice, the second copy with its payload members in another order (same canonical form, same status_id); E_DUPLICATE_REVOCATION.",
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env), vals(aliceSt, reordered(aliceSt))), expInvalid("E_DUPLICATE_REVOCATION"))
	add("dlg-duplicate-delegation", "adversarial",
		"RFC-0004 D4: the root delegation appears twice (the second copy with payload members reordered, same delegation_id); E_DUPLICATE_DELEGATION.",
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env, reordered(root.env)), vals(aliceSt)), expInvalid("E_DUPLICATE_DELEGATION"))

	algX := func(env canonical.Value) canonical.Value { return set(env, "signature.alg", S("X")) }
	unusedX := algX(g.status("alice", stAt, nil, []string{fillerID("unused")}))
	add("dlg-unused-status-alg-x", "indeterminate",
		`RFC-0004 S5, §8.8: an unused Alice status with alg "X" is noted E_UNSUPPORTED_ALG; the consent still counts (baseline fresh status), so state ACCEPTED, missing [], window null, delegation_revocation "fresh".`,
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env), vals(aliceSt, unusedX)), acceptedIndet("E_UNSUPPORTED_ALG", "fresh", baseEntry))
	add("dlg-used-delegation-alg-x", "indeterminate",
		`RFC-0004 D6, RFC-0003 C10 step 3: the root delegation has alg "X": noted at D6, unusable; the consent resolving to it is not counted and adds no note. First note E_UNSUPPORTED_ALG, Alice missing.`,
		inv(), bw(tp, vals(aliceD, bobC), vals(algX(root.env)), vals(aliceSt)), aliceMissing("E_UNSUPPORTED_ALG"))
	add("dlg-revoking-status-alg-x", "indeterminate",
		`RFC-0003 §8: an Alice status with alg "X" lists the root in revoked; unusable statuses take no part in revocation, so the consent counts; INDETERMINATE E_UNSUPPORTED_ALG (not E_REVOKED), state ACCEPTED.`,
		inv("NEG-010"), bw(tp, vals(aliceD, bobC), vals(root.env), vals(aliceSt, algX(revokingSt))), acceptedIndet("E_UNSUPPORTED_ALG", "fresh", baseEntry))
	add("dlg-unused-delegation-alg-x", "indeterminate",
		`RFC-0004 D6: an unused delegation with alg "X" alongside the baseline is noted; the consent counts; state ACCEPTED, INDETERMINATE E_UNSUPPORTED_ALG.`,
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env, algX(g.link(g.dbase("alice", "agent-b", "unused")).env)), vals(aliceSt)),
		acceptedIndet("E_UNSUPPORTED_ALG", "fresh", baseEntry))

	big := func(nActive, nRevoked int) canonical.Value {
		active := append([]string{root.id}, fillers("active", nActive-1)...)
		return g.status("alice", stAt, active, fillers("revoked", nRevoked))
	}
	add("dlg-status-256-ids", "valid",
		"RFC-0003 §5.1: an Alice status with exactly 256 active ids (including the root) and 256 revoked ids, disjoint and unrelated to the chain; VALID.",
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env), vals(big(256, 256))), validFresh)
	add("dlg-status-257-active", "invalid",
		"RFC-0003 §5.1, S1: 257 active ids (maximum 256), E_SCHEMA.",
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env), vals(big(257, 0))), expInvalid("E_SCHEMA"))
	add("dlg-status-257-revoked", "invalid",
		"RFC-0003 §5.1, S1: 257 revoked ids (maximum 256), E_SCHEMA.",
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env), vals(big(1, 257))), expInvalid("E_SCHEMA"))

	add("dlg-active-by-delegate", "adversarial",
		"RFC-0003 §9 condition 1: the only status is from agent-a (the delegate), listing the root as active with issued_at = at; the root is issued by Alice, so not fresh: E_REVOCATION_STALE.",
		inv("NEG-010"), bw(tp, vals(aliceD, bobC), vals(root.env), vals(g.status("agent-a", verifyAt, []string{root.id}, nil))), aliceMissing("E_REVOCATION_STALE"))
	add("dlg-active-by-third-party", "adversarial",
		"RFC-0003 §9 condition 1: the only status is from Charlie, listing the root as active with issued_at = at; E_REVOCATION_STALE.",
		inv("NEG-010"), bw(tp, vals(aliceD, bobC), vals(root.env), vals(g.status("charlie", verifyAt, []string{root.id}, nil))), aliceMissing("E_REVOCATION_STALE"))
	_, b = twoLink(nil, nil, func(r, l link) []canonical.Value {
		return vals(g.status("alice", stAt, []string{r.id, l.id}, nil))
	})
	add("dlg-active-leaf-by-root-issuer", "adversarial",
		"RFC-0003 §9 condition 1: chain alice -> agent-a -> agent-b, both check=status; one Alice status lists both ids as active and no agent-a status exists. The leaf is issued by agent-a: E_REVOCATION_STALE.",
		inv("NEG-010"), b, aliceMissing("E_REVOCATION_STALE"))

	oldSt := "2026-12-07T09:00:00Z" // 27 h before at: older than max_age 86400
	_, b = twoLink(nil, checkNone24h, func(r, l link) []canonical.Value {
		return vals(g.status("alice", oldSt, []string{r.id}, nil))
	})
	add("dlg-stale-root-check-none-leaf", "indeterminate",
		"RFC-0003 C15.3: chain alice -> agent-a -> agent-b with a check=status root whose only status is older than max_age and a check=none leaf inside its window; every link is checked, E_REVOCATION_STALE.",
		inv("NEG-010"), b, aliceMissing("E_REVOCATION_STALE"))
	_, b = twoLink(nil, nil, func(r, l link) []canonical.Value {
		return vals(g.status("alice", oldSt, []string{r.id}, nil), g.status("agent-a", stAt, []string{l.id}, nil))
	})
	add("dlg-stale-root-fresh-leaf", "indeterminate",
		"RFC-0003 C15.3: the same chain with a check=status leaf that has a fresh agent-a status; the root is still stale, E_REVOCATION_STALE.",
		inv("NEG-010"), b, aliceMissing("E_REVOCATION_STALE"))
	add("dlg-stale-intermediate", "indeterminate",
		"RFC-0003 C15.3: chain alice -> agent-a -> agent-b -> agent-a, every link check=status; root and leaf fresh, the intermediate link (issued by agent-a) only listed in an agent-a status older than max_age; E_REVOCATION_STALE.",
		inv("NEG-010"), bw(tp, vals(midConsent, bobC), envs(mid), vals(
			g.status("alice", stAt, []string{mid[0].id}, nil),
			g.status("agent-a", oldSt, []string{mid[1].id}, nil),
			g.status("agent-b", stAt, []string{mid[2].id}, nil))), aliceMissing("E_REVOCATION_STALE"))

	_, b = oneLink(checkNone24h, func(id string) []canonical.Value { return vals(g.status("alice", stAt, nil, []string{id})) })
	add("dlg-revoked-check-none-root", "adversarial",
		"RFC-0003 §4.1, C14: a check=none root listed in revoked by a usable Alice status; C14 applies whatever check, E_REVOKED.",
		inv("NEG-010"), b, expInvalid("E_REVOKED"))
	_, b = twoLink(nil, checkNone24h, func(r, l link) []canonical.Value {
		return vals(g.status("alice", stAt, []string{r.id}, nil), g.status("agent-a", stAt, nil, []string{l.id}))
	})
	add("dlg-revoked-check-none-leaf", "adversarial",
		"RFC-0003 C14: chain alice -> agent-a -> agent-b with a fresh check=status root and a check=none leaf that a usable agent-a status lists in revoked; E_REVOKED.",
		inv("NEG-010"), b, expInvalid("E_REVOKED"))

	// ------------------------------------------------------------------
	// Signers and keys
	// ------------------------------------------------------------------
	rejected := func(i int) string { return identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[i])) }
	smallKey := rejected(0)
	aliceDSig := sigValue(aliceD)
	add("dlg-consent-small-order-signer", "adversarial",
		fmt.Sprintf("RFC-0004 C6: a delegated consent signed under %s (RFC-0006 §6.5 entry 1, small order), named by no delegation; E_KEY at C6, before any signature operation or chain resolution.", identity.RejectedEncodings[0]),
		inv("NEG-003"), bw(tp, vals(agreement.Envelope(g.dpayload(tp, "alice", "resource-owner", "agent-a", root.id), agreement.AlgEd25519, smallKey, aliceDSig), bobC), vals(root.env), vals(aliceSt)),
		expInvalid("E_KEY"))
	add("dlg-consent-signer-is-participant", "adversarial",
		"RFC-0004 C6: a consent carrying authority signed by the participant herself (Alice); E_SIGNER_MISMATCH.",
		inv("NEG-003"), bw(tp, vals(agreement.Sign(g.dpayload(tp, "alice", "resource-owner", "agent-a", root.id), g.actors["alice"].sk), bobC), vals(root.env), vals(aliceSt)),
		expInvalid("E_SIGNER_MISMATCH"))
	_, b = oneLink(func(d *authority.Delegation) { d.Audience = alice }, aliceAt(stAt))
	add("dlg-issuer-equals-audience", "invalid",
		"RFC-0003 §4.1, D1: a delegation whose audience equals its issuer (Alice -> Alice), E_SCHEMA.",
		inv(), b, expInvalid("E_SCHEMA"))

	rawEnvelope := func(d authority.Delegation, key string) canonical.Value {
		return agreement.Envelope(d.Value(), agreement.AlgEd25519, key, sigValue(root.env))
	}
	badIssuer := g.dbase("alice", "agent-a", "root")
	badIssuer.Issuer = rejected(1)
	add("dlg-issuer-key-rejected", "adversarial",
		fmt.Sprintf("RFC-0004 D2: the delegation issuer key is %s (RFC-0006 §6.5 entry 2), E_KEY.", identity.RejectedEncodings[1]),
		inv(), bw(tp, vals(aliceD, bobC), vals(rawEnvelope(badIssuer, badIssuer.Issuer)), vals(aliceSt)), expInvalid("E_KEY"))
	badAud := g.dbase("alice", "agent-a", "root")
	badAud.Audience = rejected(2)
	add("dlg-audience-key-rejected", "adversarial",
		fmt.Sprintf("RFC-0004 D2: the delegation audience key is %s (RFC-0006 §6.5 entry 3), E_KEY.", identity.RejectedEncodings[2]),
		inv(), bw(tp, vals(aliceD, bobC), vals(g.link(badAud).env), vals(aliceSt)), expInvalid("E_KEY"))
	badStIssuer := rejected(3)
	add("dlg-status-issuer-key-rejected", "adversarial",
		fmt.Sprintf("RFC-0004 S2: the status issuer key is %s (RFC-0006 §6.5 entry 4), E_KEY.", identity.RejectedEncodings[3]),
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env), vals(aliceSt,
			agreement.Envelope(authority.Status{Issuer: badStIssuer, IssuedAt: stAt, Active: []string{root.id}}.Value(), agreement.AlgEd25519, badStIssuer, sigValue(aliceSt)))),
		expInvalid("E_KEY"))
	add("dlg-delegation-signer-mismatch", "adversarial",
		"RFC-0004 D5: the root delegation is signed by Mallory (signature.key = Mallory, not the issuer Alice); E_SIGNER_MISMATCH.",
		inv("NEG-003"), bw(tp, vals(aliceD, bobC), vals(authority.SignDelegation(rootD.Value(), g.actors["mallory"].sk)), vals(aliceSt)), expInvalid("E_SIGNER_MISMATCH"))
	add("dlg-status-signer-mismatch", "adversarial",
		"RFC-0004 S4: a status naming Alice as issuer is signed by Mallory; E_SIGNER_MISMATCH.",
		inv("NEG-010"), bw(tp, vals(aliceD, bobC), vals(root.env), vals(authority.SignStatus(authority.Status{Issuer: alice, IssuedAt: stAt, Active: []string{root.id}}.Value(), g.actors["mallory"].sk))),
		expInvalid("E_SIGNER_MISMATCH"))

	sToL := func(env canonical.Value) canonical.Value {
		raw, _ := identity.DecodeB64URL(sigValue(env))
		return set(env, "signature.value", S(identity.EncodeB64URL(append(append([]byte{}, raw[:32]...), le32(edL)...))))
	}
	signRaw := func(tag string, payload canonical.Value) string {
		return identity.EncodeB64URL(ed25519.Sign(g.actors["alice"].sk, agreement.SigningInput(tag, payload)))
	}
	rootP := rootD.Value()
	add("dlg-delegation-sig-s-equals-l", "adversarial",
		"RFC-0004 D7, RFC-0006 §6.4 step 2: the root delegation signature has S = L; E_SIGNATURE_ENCODING.",
		inv(), bw(tp, vals(aliceD, bobC), vals(sToL(root.env)), vals(aliceSt)), expInvalid("E_SIGNATURE_ENCODING"))
	add("dlg-delegation-wrong-tag-consent", "adversarial",
		`RFC-0006 §6.2, RFC-0004 D8: Alice signed the delegation payload under the consent tag "warded/v1/consent" instead of "warded/v1/delegation"; E_SIGNATURE.`,
		inv("NEG-009"), bw(tp, vals(aliceD, bobC), vals(agreement.Envelope(rootP, agreement.AlgEd25519, alice, signRaw(agreement.TagConsent, rootP))), vals(aliceSt)),
		expInvalid("E_SIGNATURE"))
	add("dlg-delegation-wrong-tag-hash", "adversarial",
		`RFC-0006 §5-§6.2 (disjoint namespaces), D8: Alice signed the delegation payload under the hash tag "warded/v1/delegation-id"; E_SIGNATURE.`,
		inv("NEG-009"), bw(tp, vals(aliceD, bobC), vals(agreement.Envelope(rootP, agreement.AlgEd25519, alice, signRaw(authority.TagDelegationID, rootP))), vals(aliceSt)),
		expInvalid("E_SIGNATURE"))
	add("dlg-delegation-modified-after-signing", "adversarial",
		"RFC-0004 D8: the root delegation's roles were changed to [\"resource-owner\",\"counterparty\"] after Alice signed; E_SIGNATURE (D8 runs before any consent uses it).",
		inv("NEG-005"), bw(tp, vals(aliceD, bobC), vals(set(root.env, "payload.roles", canonical.Array(S("resource-owner"), S("counterparty")))), vals(aliceSt)),
		expInvalid("E_SIGNATURE"))
	add("dlg-status-sig-s-equals-l", "adversarial",
		"RFC-0004 S6, RFC-0006 §6.4 step 2: the status signature has S = L; E_SIGNATURE_ENCODING.",
		inv(), bw(tp, vals(aliceD, bobC), vals(root.env), vals(sToL(aliceSt))), expInvalid("E_SIGNATURE_ENCODING"))
	stP := authority.Status{Issuer: alice, IssuedAt: stAt, Active: []string{root.id}}.Value()
	add("dlg-status-wrong-tag-delegation", "adversarial",
		`RFC-0006 §6.2, RFC-0004 S7: Alice signed the status payload under "warded/v1/delegation" instead of "warded/v1/revocation-status"; E_SIGNATURE.`,
		inv("NEG-009"), bw(tp, vals(aliceD, bobC), vals(root.env), vals(agreement.Envelope(stP, agreement.AlgEd25519, alice, signRaw(authority.TagDelegation, stP)))),
		expInvalid("E_SIGNATURE"))

	// ------------------------------------------------------------------
	// Shape and attenuation (C11, C12)
	// ------------------------------------------------------------------
	charlieRoot := g.link(g.dbase("charlie", "agent-a", "charlie-root"))
	add("dlg-root-issuer-not-participant", "adversarial",
		"RFC-0003 C11: the root is issued by Charlie, not by the consenting participant Alice; E_AUTHORITY_CHAIN.",
		inv("NEG-003"), bw(tp, vals(g.dconsent(tp, "alice", "resource-owner", "agent-a", charlieRoot.id), bobC), vals(charlieRoot.env),
			vals(g.status("charlie", stAt, []string{charlieRoot.id}, nil))), expInvalid("E_AUTHORITY_CHAIN"))
	_, b = twoLink(nil, func(d *authority.Delegation) {
		d.Issuer = g.did("charlie")
	}, func(r, l link) []canonical.Value {
		return vals(g.status("alice", stAt, []string{r.id}, nil), g.status("charlie", stAt, []string{l.id}, nil))
	})
	add("dlg-link-issuer-not-parent-audience", "adversarial",
		"RFC-0003 C11: the leaf names the root as parent but is issued by Charlie, not by the root's audience agent-a; E_AUTHORITY_CHAIN.",
		inv("NEG-003"), b, expInvalid("E_AUTHORITY_CHAIN"))
	add("dlg-leaf-audience-not-signer", "adversarial",
		"RFC-0003 C11: the consent under the root (audience agent-a) is signed by agent-b; E_AUTHORITY_CHAIN.",
		inv("NEG-003"), bw(tp, vals(g.dconsent(tp, "alice", "resource-owner", "agent-b", root.id), bobC), vals(root.env), vals(aliceSt)),
		expInvalid("E_AUTHORITY_CHAIN"))

	amplify := func(name, desc string, modR, modL func(*authority.Delegation)) {
		_, b := twoLink(modR, modL, bothFresh)
		add(name, "adversarial", "RFC-0003 §7, C12: "+desc+"; E_AMPLIFICATION.", inv("NEG-005"), b, expInvalid("E_AMPLIFICATION"))
	}
	amplify("dlg-amp-action", "the leaf adds the action agreement.amend not in the root", nil,
		func(d *authority.Delegation) { d.Actions = []string{authority.ActionConsent, "agreement.amend"} })
	amplify("dlg-amp-role", "the leaf adds the role counterparty not in the root", nil,
		func(d *authority.Delegation) { d.Roles = []string{"resource-owner", "counterparty"} })
	amplify("dlg-amp-agreements-dropped", "the root restricts agreements (and counterparties) and the leaf has no agreements (it keeps counterparties)",
		func(d *authority.Delegation) { d.Agreements = []string{tpID} }, nil)
	amplify("dlg-amp-agreements-not-subset", "the leaf's agreements add one not in the root's",
		func(d *authority.Delegation) { d.Agreements = []string{tpID} },
		func(d *authority.Delegation) { d.Agreements = []string{tpID, mvpID} })
	amplify("dlg-amp-counterparties-dropped", "the root restricts counterparties (and agreements) and the leaf has no counterparties (it keeps agreements)",
		func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{tpID}, []string{bob} },
		func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{tpID}, nil })
	amplify("dlg-amp-counterparties-not-subset", "the leaf's counterparties add Charlie, not in the root's",
		func(d *authority.Delegation) { d.Counterparties = []string{bob} },
		func(d *authority.Delegation) { d.Counterparties = []string{bob, g.did("charlie")} })
	amplify("dlg-amp-commitments-dropped", `the root has commitments "none" and the leaf does not`,
		func(d *authority.Delegation) { d.CommitmentsNone = true }, nil)
	amplify("dlg-amp-delegate-zero-parent", "the root has delegate 0 and still has a child",
		func(d *authority.Delegation) { d.Delegate = 0 }, nil)
	amplify("dlg-amp-delegate-not-smaller", "root delegate 1, leaf delegate 1 (must be at most 0)", nil,
		func(d *authority.Delegation) { d.Delegate = 1 })
	amplify("dlg-amp-not-before-earlier", "the leaf's not_before (2026-12-07) is earlier than the root's (2026-12-08)", nil,
		func(d *authority.Delegation) { d.NotBefore = "2026-12-07T00:00:00Z" })
	amplify("dlg-amp-not-after-later", "the leaf's not_after (2027-02-08) is later than the root's (2027-01-08)", nil,
		func(d *authority.Delegation) { d.NotAfter = "2027-02-08T00:00:00Z" })

	// ------------------------------------------------------------------
	// Caveats and scope (C13)
	// ------------------------------------------------------------------
	l, b = oneLink(func(d *authority.Delegation) {
		d.Agreements, d.Counterparties, d.CommitmentsNone = []string{tpID}, []string{bob}, true
	}, aliceAt(stAt))
	add("dlg-valid-all-caveats", "valid",
		`RFC-0003 §7.3-§7.5, C13: the root restricts agreements to this agreement_id, counterparties to Bob and commitments to "none" (the only commitment is by Bob); VALID.`,
		inv("NEG-003"), b, withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh", entry1(l.id, stAt)))
	scope := func(name, desc string, mod func(*authority.Delegation)) {
		_, b := oneLink(mod, aliceAt(stAt))
		add(name, "adversarial", "RFC-0003 C13: "+desc+"; E_SCOPE.", inv("NEG-003"), b, expInvalid("E_SCOPE"))
	}
	scope("dlg-scope-action-missing", `the leaf actions are ["agreement"], without agreement.consent (no implication semantics)`,
		func(d *authority.Delegation) { d.Actions = []string{"agreement"} })
	scope("dlg-scope-role", `the consent role resource-owner is not in the leaf roles ["owner"]`,
		func(d *authority.Delegation) { d.Roles = []string{"owner"} })
	scope("dlg-scope-agreements", "the leaf agreements list only another agreement_id",
		func(d *authority.Delegation) { d.Agreements = []string{mvpID} })
	scope("dlg-scope-counterparties", "the leaf counterparties list only Charlie; Bob, a participant other than Alice, is missing",
		func(d *authority.Delegation) { d.Counterparties = []string{g.did("charlie")} })
	tpCommit := set(tp, "commitments", canonical.Array(
		canonical.Object(canonical.M("id", S("c1")), canonical.M("by", S(bob)), canonical.M("text", S("Bob answers scheduling requests within 2 business days."))),
		canonical.Object(canonical.M("id", S("c2")), canonical.M("by", S(alice)), canonical.M("text", S("Alice shares her calendar.")))))
	cnD := g.dbase("alice", "agent-a", "root")
	cnD.CommitmentsNone = true
	cn := g.link(cnD)
	add("dlg-scope-commitments-none", "adversarial",
		`RFC-0003 §7.5, C13: the root has commitments "none" and the agreement has a commitment by Alice (c2); E_SCOPE.`,
		inv("NEG-003"), bw(tpCommit, vals(g.dconsent(tpCommit, "alice", "resource-owner", "agent-a", cn.id), g.consent(tpCommit, "bob", "counterparty")),
			vals(cn.env), vals(g.status("alice", stAt, []string{cn.id}, nil))), expInvalid("E_SCOPE"))
	mvpOthers := vals(g.consent(mvp, "agent-a", "agent"), g.consent(mvp, "bob", "counterparty"), g.consent(mvp, "charlie", "participant"))
	// The self-dealing roots restrict agreements to the MVP agreement and
	// carry no counterparties, so every other C13 check passes and only the
	// participant-audience rule fails.
	mvpOnly := func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{mvpID}, nil }
	sdRootD := g.dbase("alice", "agent-a", "sd-leaf-root")
	mvpOnly(&sdRootD)
	sdRoot := g.link(sdRootD)
	add("dlg-self-dealing-leaf-audience", "adversarial",
		"RFC-0003 §7.7, C13: in the MVP agreement agent-a is a participant; Alice's consent is delegated to agent-a by a root restricted to agreements [MVP agreement_id] (fresh Alice status). A link audience is a participant: E_SCOPE.",
		inv("NEG-003"), bw(mvp, append(vals(g.dconsent(mvp, "alice", "resource-owner", "agent-a", sdRoot.id)), mvpOthers...), vals(sdRoot.env),
			vals(g.status("alice", stAt, []string{sdRoot.id}, nil))),
		expInvalid("E_SCOPE"))
	sd := g.chain(func() authority.Delegation {
		d := g.dbase("alice", "agent-a", "sd-root")
		d.Delegate = 1
		mvpOnly(&d)
		return d
	}(),
		func() authority.Delegation { d := g.dbase("agent-a", "agent-b", "sd-leaf"); mvpOnly(&d); return d }())
	add("dlg-self-dealing-intermediate-audience", "adversarial",
		"RFC-0003 §7.7, C13: in the MVP agreement, chain alice -> agent-a -> agent-b with agent-b signing, both links restricted to agreements [MVP agreement_id]; the intermediate audience agent-a is a participant: E_SCOPE.",
		inv("NEG-003"), bw(mvp, append(vals(g.dconsent(mvp, "alice", "resource-owner", "agent-b", sd[1].id)), mvpOthers...), envs(sd), vals(
			g.status("alice", stAt, []string{sd[0].id}, nil), g.status("agent-a", stAt, []string{sd[1].id}, nil))),
		expInvalid("E_SCOPE"))

	bobToA := g.dbase("bob", "agent-a", "dual-bob")
	bobToA.Roles, bobToA.Counterparties = []string{"counterparty"}, []string{alice}
	dual := g.link(bobToA)
	add("dlg-dual-agency", "valid",
		"RFC-0003 §7.7, §12: Alice and Bob each delegate to agent-a (not a participant), which signs both consents. The participant-audience rule compares keys only, so VALID with two entries, both with signer agent-a, ordered as participants.",
		inv("NEG-003"), bw(tp, vals(aliceD, g.dconsent(tp, "bob", "counterparty", "agent-a", dual.id)), vals(root.env, dual.env),
			vals(aliceSt, g.status("bob", stAt, []string{dual.id}, nil))),
		withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh", baseEntry,
			authEntry{Participant: bob, Signer: agentA, Chain: []string{dual.id}, StatusTimes: times(stAt)}))

	schemaD := func(name, desc string, mod func(*authority.Delegation)) {
		_, b := oneLink(mod, aliceAt(stAt))
		add(name, "invalid", "RFC-0003 §4.1, RFC-0004 D1: "+desc+" (E_SCHEMA).", inv(), b, expInvalid("E_SCHEMA"))
	}
	schemaD("dlg-schema-empty-roles", "roles is []", func(d *authority.Delegation) { d.Roles = []string{} })
	schemaD("dlg-schema-empty-actions", "actions is []", func(d *authority.Delegation) { d.Actions = []string{} })
	schemaD("dlg-schema-empty-agreements", "agreements is [] (the root keeps counterparties [bob])", func(d *authority.Delegation) { d.Agreements = []string{} })
	schemaD("dlg-schema-empty-counterparties", "counterparties is [] (the root has agreements [this agreement_id])", func(d *authority.Delegation) {
		d.Agreements, d.Counterparties = []string{tpID}, []string{}
	})
	schemaD("dlg-schema-action-trailing-newline", `action "agreement.consent\n"`, func(d *authority.Delegation) { d.Actions = []string{"agreement.consent\n"} })
	schemaD("dlg-schema-action-uppercase", `action "Agreement.consent"`, func(d *authority.Delegation) { d.Actions = []string{"Agreement.consent"} })
	schemaD("dlg-schema-action-wildcard", `action "agreement.*" (no wildcard semantics; fails the pattern)`, func(d *authority.Delegation) { d.Actions = []string{"agreement.*"} })
	schemaD("dlg-schema-delegate-8", "delegate 8 (maximum 7)", func(d *authority.Delegation) { d.Delegate = 8 })

	// ------------------------------------------------------------------
	// Root caveat rule (D1, warded/0.3, RFC-0003 §4.1)
	// ------------------------------------------------------------------
	openRoot := func(d *authority.Delegation) { d.Agreements, d.Counterparties = nil, nil }
	_, b = oneLink(openRoot, aliceAt(stAt))
	add("dlg-root-no-caveats", "invalid",
		"RFC-0003 §4.1, RFC-0004 D1 (warded/0.3): the root used by Alice's consent has neither agreements nor counterparties (an open grant, VALID under warded/0.2); E_SCHEMA.",
		inv("NEG-003"), b, expInvalid("E_SCHEMA"))
	openD := g.dbase("alice", "agent-b", "open-unused")
	openRoot(&openD)
	add("dlg-root-no-caveats-unused", "invalid",
		"RFC-0003 §4.1, RFC-0004 §8.5 D1 (warded/0.3): the baseline bundle plus a second root (alice -> agent-b) with neither agreements nor counterparties that no consent uses; every delegation is checked, E_SCHEMA.",
		inv("NEG-003"), bw(tp, vals(aliceD, bobC), vals(root.env, g.link(openD).env), vals(aliceSt)), expInvalid("E_SCHEMA"))
	l, b = oneLink(func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{tpID}, nil }, aliceAt(stAt))
	add("dlg-root-agreements-only", "valid",
		"RFC-0003 §4.1, §7.3: the root carries agreements [this agreement_id] and no counterparties; it satisfies the root rule and the scope, VALID.",
		inv("NEG-003"), b, withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh", entry1(l.id, stAt)))
	l, b = oneLink(func(d *authority.Delegation) { d.Agreements, d.Counterparties = nil, []string{bob} }, aliceAt(stAt))
	add("dlg-root-counterparties-only", "valid",
		"RFC-0003 §4.1, §7.4: the root carries counterparties [bob] and no agreements (the baseline root); it satisfies the root rule and the scope, VALID.",
		inv("NEG-003"), b, withAuth(expValid(tpID, "WITHIN_VALIDITY"), "fresh", entry1(l.id, stAt)))
	amplify("dlg-nonroot-no-caveats", "chain alice -> agent-a -> agent-b whose root carries counterparties [bob] and whose leaf carries neither agreements nor counterparties; the root rule of D1 does not apply to a non-root link (not E_SCHEMA), but the leaf drops the root's counterparties",
		nil, openRoot)

	// ------------------------------------------------------------------
	// Schema (D1, S1, B2, C1)
	// ------------------------------------------------------------------
	schemaP := func(name, desc string, p canonical.Value) {
		env := authority.SignDelegation(p, g.actors["alice"].sk)
		l := authority.DelegationID(p)
		add(name, "invalid", "RFC-0003 §4.1, RFC-0004 D1: "+desc+" (E_SCHEMA).", inv(),
			bw(tp, vals(g.dconsent(tp, "alice", "resource-owner", "agent-a", l), bobC), vals(env), vals(g.status("alice", stAt, []string{l}, nil))),
			expInvalid("E_SCHEMA"))
	}
	schemaP("dlg-schema-issued-at", "the delegation carries issued_at (listed for statuses only)", set(rootP, "issued_at", S(stAt)))
	schemaP("dlg-schema-unknown-member", "an unknown member note", set(rootP, "note", S("x")))
	schemaP("dlg-schema-no-not-before", "validity without not_before", del(rootP, "validity.not_before"))
	schemaP("dlg-schema-none-with-max-age", `revocation {"check":"none","max_age":60}`,
		set(rootP, "revocation", canonical.Object(canonical.M("check", S("none")), canonical.M("max_age", canonical.Int(60)))))
	schemaP("dlg-schema-status-without-max-age", `revocation {"check":"status"}`,
		set(rootP, "revocation", canonical.Object(canonical.M("check", S("status")))))
	schemaP("dlg-schema-check-crl", `revocation check "crl"`, set(rootP, "revocation.check", S("crl")))
	schemaP("dlg-schema-commitments-all", `commitments "all" (only "none" exists)`, set(rootP, "commitments", S("all")))
	schemaP("dlg-schema-spec-0-1", `delegation spec "warded/0.1" inside a warded/0.8 bundle`, set(rootP, "spec", S("warded/0.1")))
	schemaP("dlg-schema-spec-0-2", `delegation spec "warded/0.2" (an earlier protocol version) inside a warded/0.8 bundle`, set(rootP, "spec", S("warded/0.2")))

	schemaS := func(name, desc string, p canonical.Value) {
		add(name, "invalid", "RFC-0003 §5.1, RFC-0004 S1: "+desc+" (E_SCHEMA).", inv(),
			bw(tp, vals(aliceD, bobC), vals(root.env), vals(authority.SignStatus(p, g.actors["alice"].sk))), expInvalid("E_SCHEMA"))
	}
	schemaS("dlg-schema-status-unknown-member", "the status has an unknown member sequence", set(stP, "sequence", canonical.Int(1)))
	schemaS("dlg-schema-status-non-hashref", "an active id with uppercase hex is not a hashref",
		set(stP, "active", canonical.Array(S("sha256:"+strings.ToUpper(root.id[7:])))))
	schemaS("dlg-schema-status-spec-0-1", `status spec "warded/0.1" inside a warded/0.8 bundle`, set(stP, "spec", S("warded/0.1")))
	schemaS("dlg-schema-status-spec-0-2", `status spec "warded/0.2" (an earlier protocol version) inside a warded/0.8 bundle`, set(stP, "spec", S("warded/0.2")))

	baseB := agreement.BundleWith(tp, vals(aliceD, bobC), vals(root.env), vals(aliceSt))
	b2 := func(name, desc string, bundle canonical.Value) {
		add(name, "invalid", "RFC-0004 B2: "+desc+" (E_SCHEMA).", inv(), pretty(bundle), expInvalid("E_SCHEMA"))
	}
	for _, member := range []string{"delegations", "revocations"} {
		el := root.env
		if member == "revocations" {
			el = aliceSt
		}
		many := make([]canonical.Value, 33)
		for i := range many {
			many[i] = el
		}
		b2("dlg-schema-"+member+"-33", member+" has 33 elements (maximum 32)", set(baseB, member, canonical.Array(many...)))
		b2("dlg-schema-"+member+"-object", member+" is an object, not an array", set(baseB, member, canonical.Object()))
		b2("dlg-schema-"+member+"-null", member+" is null (absent is [], null is never valid)", set(baseB, member, canonical.Null()))
	}
	add("dlg-schema-delegation-not-object", "invalid",
		"RFC-0004 D1: a delegations element is the number 42 (E_SCHEMA).",
		inv(), pretty(set(baseB, "delegations", canonical.Array(canonical.Int(42)))), expInvalid("E_SCHEMA"))
	add("dlg-schema-status-not-object", "invalid",
		"RFC-0004 S1: a revocations element is the number 42 (E_SCHEMA).",
		inv(), pretty(set(baseB, "revocations", canonical.Array(canonical.Int(42)))), expInvalid("E_SCHEMA"))
	add("dlg-schema-consent-authority-not-hashref", "invalid",
		`RFC-0004 §6.1, C1: the consent authority is "sha256:" followed by 63 hex digits, not a hashref (E_SCHEMA).`,
		inv(), bw(tp, vals(g.dconsent(tp, "alice", "resource-owner", "agent-a", root.id[:70]), bobC), vals(root.env), vals(aliceSt)),
		expInvalid("E_SCHEMA"))

	// ------------------------------------------------------------------
	// Spec
	// ------------------------------------------------------------------
	tp01 := set(tp, "spec", S("warded/0.1"))
	c01 := func(name, role string) canonical.Value {
		return g.signAs(set(g.payload(tp01, name, role), "spec", S("warded/0.1")), name)
	}
	b01 := set(agreement.Bundle(tp01, c01("alice", "resource-owner"), c01("bob", "counterparty")), "spec", S("warded/0.1"))
	add("dlg-warded-0-1-bundle", "indeterminate",
		`RFC-0004 B1, §14: a well-formed warded/0.1 (M1) bundle, with a warded/0.1 agreement and consents, halts with E_UNSUPPORTED_SPEC; delegation_revocation and authority are null.`,
		inv(), pretty(b01), expIndet("E_UNSUPPORTED_SPEC", "", nil))

	// A well-formed warded/0.2 (M2) bundle: every object declares
	// warded/0.2 and is correctly signed; Alice's consent is delegated to
	// agent-a by an open root (valid under warded/0.2) with a fresh status.
	const v02 = "warded/0.2"
	tp02 := set(tp, "spec", S(v02))
	open02D := g.dbase("alice", "agent-a", "root")
	openRoot(&open02D)
	root02P := set(open02D.Value(), "spec", S(v02))
	root02ID := authority.DelegationID(root02P)
	alice02 := agreement.Sign(set(g.dpayload(tp02, "alice", "resource-owner", "agent-a", root02ID), "spec", S(v02)), g.actors["agent-a"].sk)
	bob02 := g.signAs(set(g.payload(tp02, "bob", "counterparty"), "spec", S(v02)), "bob")
	st02 := authority.SignStatus(set(authority.Status{Issuer: alice, IssuedAt: stAt, Active: []string{root02ID}}.Value(), "spec", S(v02)), g.actors["alice"].sk)
	b02 := set(agreement.BundleWith(tp02, vals(alice02, bob02), vals(authority.SignDelegation(root02P, g.actors["alice"].sk)), vals(st02)), "spec", S(v02))
	add("dlg-warded-0-2-bundle", "indeterminate",
		`RFC-0004 B1, §14.1: a well-formed warded/0.2 (M2) bundle, with a warded/0.2 agreement, consents, delegation (an open root) and status, and a delegated consent, halts with E_UNSUPPORTED_SPEC; delegation_revocation and authority are null.`,
		inv(), pretty(b02), expIndet("E_UNSUPPORTED_SPEC", "", nil))

	// ------------------------------------------------------------------
	// Added by warded/0.4 (RFC-0004 §14.5). Appended after every earlier
	// vector so that the numbering of existing vectors is unchanged.
	// ------------------------------------------------------------------
	// A well-formed warded/0.3 bundle: the baseline (a restricted root, as
	// warded/0.3 requires) with every object declaring warded/0.3.
	const v03 = "warded/0.3"
	tp03 := set(tp, "spec", S(v03))
	root03P := set(rootD.Value(), "spec", S(v03))
	root03ID := authority.DelegationID(root03P)
	alice03 := agreement.Sign(set(g.dpayload(tp03, "alice", "resource-owner", "agent-a", root03ID), "spec", S(v03)), g.actors["agent-a"].sk)
	bob03 := g.signAs(set(g.payload(tp03, "bob", "counterparty"), "spec", S(v03)), "bob")
	st03 := authority.SignStatus(set(authority.Status{Issuer: alice, IssuedAt: stAt, Active: []string{root03ID}}.Value(), "spec", S(v03)), g.actors["alice"].sk)
	b03 := set(agreement.BundleWith(tp03, vals(alice03, bob03), vals(authority.SignDelegation(root03P, g.actors["alice"].sk)), vals(st03)), "spec", S(v03))
	add("dlg-warded-0-3-bundle", "indeterminate",
		`RFC-0004 B1, §14.1: a well-formed warded/0.3 bundle (the baseline with a restricted root), with a warded/0.3 agreement, consents, delegation and status, and a delegated consent, halts with E_UNSUPPORTED_SPEC; delegation_revocation and authority are null.`,
		inv(), pretty(b03), expIndet("E_UNSUPPORTED_SPEC", "", nil))
	schemaP("dlg-schema-spec-0-3", `delegation spec "warded/0.3" (an earlier protocol version) inside a warded/0.8 bundle`, set(rootP, "spec", S(v03)))
	schemaS("dlg-schema-status-spec-0-3", `status spec "warded/0.3" (an earlier protocol version) inside a warded/0.8 bundle`, set(stP, "spec", S(v03)))

	// AGR-001 of the MVP walkthrough (RFC-0005 §19 step 1, §12.4 item 5):
	// the very agreement whose agreement_id the negotiation vectors list in
	// genesis.origin. No negotiation vector can change this result.
	agr001 := g.agr001().Value()
	add("agr-001-negotiation-origin", "valid",
		"RFC-0005 §12.4 item 5, §19 steps 1 and 9: AGR-001 (alice, agent-a and bob, all self-signed), the origin of every negotiation/ vector, verified alone is VALID; its agreement_id is the genesis origin of those vectors.",
		inv("AN-001", "NEG-004", "NEG-006"), pretty(g.fullBundle(agr001)), expValid(agreement.VersionID(agr001), "WITHIN_VALIDITY"))

	// ------------------------------------------------------------------
	// Added by warded/0.5 (RFC-0004 §14.4). Appended after every earlier
	// vector so that the numbering of existing vectors is unchanged.
	// ------------------------------------------------------------------
	// A well-formed warded/0.4 (M3) bundle: the baseline with every object
	// declaring warded/0.4.
	const v04 = "warded/0.4"
	tp04 := set(tp, "spec", S(v04))
	root04P := set(rootD.Value(), "spec", S(v04))
	root04ID := authority.DelegationID(root04P)
	alice04 := agreement.Sign(set(g.dpayload(tp04, "alice", "resource-owner", "agent-a", root04ID), "spec", S(v04)), g.actors["agent-a"].sk)
	bob04 := g.signAs(set(g.payload(tp04, "bob", "counterparty"), "spec", S(v04)), "bob")
	st04 := authority.SignStatus(set(authority.Status{Issuer: alice, IssuedAt: stAt, Active: []string{root04ID}}.Value(), "spec", S(v04)), g.actors["alice"].sk)
	b04 := set(agreement.BundleWith(tp04, vals(alice04, bob04), vals(authority.SignDelegation(root04P, g.actors["alice"].sk)), vals(st04)), "spec", S(v04))
	add("dlg-warded-0-4-bundle", "indeterminate",
		`RFC-0004 B1, §14.1: a well-formed warded/0.4 (M3) bundle (the baseline with a restricted root), with a warded/0.4 agreement, consents, delegation and status, and a delegated consent, halts with E_UNSUPPORTED_SPEC; delegation_revocation, authority, lineage and depends_on are null.`,
		inv(), pretty(b04), expIndet("E_UNSUPPORTED_SPEC", "", nil))
	schemaP("dlg-schema-spec-0-4", `delegation spec "warded/0.4" (an earlier protocol version) inside a warded/0.8 bundle`, set(rootP, "spec", S(v04)))
	schemaS("dlg-schema-status-spec-0-4", `status spec "warded/0.4" (an earlier protocol version) inside a warded/0.8 bundle`, set(stP, "spec", S(v04)))

	// ------------------------------------------------------------------
	// Added by warded/0.6 (RFC-0004 §14.3): the same rules for warded/0.5.
	// Returned apart, so that agreementVectors appends them after every
	// earlier vector.
	// ------------------------------------------------------------------
	n := len(vs)
	const v05 = "warded/0.5"
	tp05 := set(tp, "spec", S(v05))
	root05P := set(rootD.Value(), "spec", S(v05))
	root05ID := authority.DelegationID(root05P)
	alice05 := agreement.Sign(set(g.dpayload(tp05, "alice", "resource-owner", "agent-a", root05ID), "spec", S(v05)), g.actors["agent-a"].sk)
	bob05 := g.signAs(set(g.payload(tp05, "bob", "counterparty"), "spec", S(v05)), "bob")
	st05 := authority.SignStatus(set(authority.Status{Issuer: alice, IssuedAt: stAt, Active: []string{root05ID}}.Value(), "spec", S(v05)), g.actors["alice"].sk)
	b05 := set(agreement.BundleWith(tp05, vals(alice05, bob05), vals(authority.SignDelegation(root05P, g.actors["alice"].sk)), vals(st05)), "spec", S(v05))
	add("dlg-warded-0-5-bundle", "indeterminate",
		`RFC-0004 B1, §14.1: a well-formed warded/0.5 (M4) bundle (the baseline with a restricted root), with a warded/0.5 agreement, consents, delegation and status, and a delegated consent, halts with E_UNSUPPORTED_SPEC; delegation_revocation, authority, lineage, depends_on, identities and key_basis are null.`,
		inv(), pretty(b05), expIndet("E_UNSUPPORTED_SPEC", "", nil))
	schemaP("dlg-schema-spec-0-5", `delegation spec "warded/0.5" (an earlier protocol version) inside a warded/0.8 bundle`, set(rootP, "spec", S(v05)))
	schemaS("dlg-schema-status-spec-0-5", `status spec "warded/0.5" (an earlier protocol version) inside a warded/0.8 bundle`, set(stP, "spec", S(v05)))

	// ------------------------------------------------------------------
	// Added by warded/0.7 (RFC-0004 §14.2): the same rules for warded/0.6,
	// then the previous version. Returned apart, after the warded/0.5 variants
	// and every M2b vector.
	// ------------------------------------------------------------------
	n6 := len(vs)
	const v06 = "warded/0.6"
	tp06 := set(tp, "spec", S(v06))
	root06P := set(rootD.Value(), "spec", S(v06))
	root06ID := authority.DelegationID(root06P)
	alice06 := agreement.Sign(set(g.dpayload(tp06, "alice", "resource-owner", "agent-a", root06ID), "spec", S(v06)), g.actors["agent-a"].sk)
	bob06 := g.signAs(set(g.payload(tp06, "bob", "counterparty"), "spec", S(v06)), "bob")
	st06 := authority.SignStatus(set(authority.Status{Issuer: alice, IssuedAt: stAt, Active: []string{root06ID}}.Value(), "spec", S(v06)), g.actors["alice"].sk)
	b06 := set(agreement.BundleWith(tp06, vals(alice06, bob06), vals(authority.SignDelegation(root06P, g.actors["alice"].sk)), vals(st06)), "spec", S(v06))
	add("dlg-warded-0-6-bundle", "indeterminate",
		`RFC-0004 B1, §14.1: a well-formed warded/0.6 (M2b) bundle (the baseline with a restricted root), with a warded/0.6 agreement, consents, delegation and status, and a delegated consent, halts with E_UNSUPPORTED_SPEC; delegation_revocation, authority, lineage, depends_on, identities and key_basis are null.`,
		inv(), pretty(b06), expIndet("E_UNSUPPORTED_SPEC", "", nil))
	schemaP("dlg-schema-spec-0-6", `delegation spec "warded/0.6" (an earlier protocol version) inside a warded/0.8 bundle`, set(rootP, "spec", S(v06)))
	schemaS("dlg-schema-status-spec-0-6", `status spec "warded/0.6" (an earlier protocol version) inside a warded/0.8 bundle`, set(stP, "spec", S(v06)))

	// ------------------------------------------------------------------
	// Added by warded/0.8 (RFC-0004 §14.1): the same rules for warded/0.7,
	// the previous version, which is in the continuity set of RFC-0004
	// §4.1: that set covers lineage elements only, so a warded/0.7 bundle
	// halts at B1 and a warded/0.7 delegation or status is E_SCHEMA.
	// Returned apart, after every earlier vector.
	// ------------------------------------------------------------------
	n7 := len(vs)
	tp07 := set(tp, "spec", S(fixturesSpec))
	root07P := set(rootD.Value(), "spec", S(fixturesSpec))
	root07ID := authority.DelegationID(root07P)
	alice07 := agreement.Sign(set(g.dpayload(tp07, "alice", "resource-owner", "agent-a", root07ID), "spec", S(fixturesSpec)), g.actors["agent-a"].sk)
	bob07 := g.signAs(set(g.payload(tp07, "bob", "counterparty"), "spec", S(fixturesSpec)), "bob")
	st07 := authority.SignStatus(set(authority.Status{Issuer: alice, IssuedAt: stAt, Active: []string{root07ID}}.Value(), "spec", S(fixturesSpec)), g.actors["alice"].sk)
	b07 := set(agreement.BundleWith(tp07, vals(alice07, bob07), vals(authority.SignDelegation(root07P, g.actors["alice"].sk)), vals(st07)), "spec", S(fixturesSpec))
	add("dlg-warded-0-7-bundle", "indeterminate",
		`RFC-0004 B1, §4.1, §14.1: a well-formed warded/0.7 (M5) bundle (the baseline with a restricted root), with a warded/0.7 agreement, consents, delegation and status, and a delegated consent, halts with E_UNSUPPORTED_SPEC: the continuity set covers lineage elements, not bundles. delegation_revocation, authority, lineage, depends_on, identities and key_basis are null.`,
		inv(), pretty(b07), expIndet("E_UNSUPPORTED_SPEC", "", nil))
	schemaP("dlg-schema-spec-0-7", `delegation spec "warded/0.7" (the previous protocol version, in the continuity set of RFC-0004 §4.1, which covers lineage elements only) inside a warded/0.8 bundle`, set(rootP, "spec", S(fixturesSpec)))
	schemaS("dlg-schema-status-spec-0-7", `status spec "warded/0.7" (the previous protocol version, in the continuity set of RFC-0004 §4.1, which covers lineage elements only) inside a warded/0.8 bundle`, set(stP, "spec", S(fixturesSpec)))

	return vs[:n:n], vs[n:n6:n6], vs[n6:n7:n7], vs[n7:]
}
