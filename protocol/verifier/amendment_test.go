// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"crypto/ed25519"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
)

// chainOf builds versions 1..n of one agreement among participants
// p0..p(k-1), linked by base, and returns them in version order.
func chainOf(n, k int) []canonical.Value {
	var out []canonical.Value
	base := ""
	for v := 1; v <= n; v++ {
		a := agreement.Agreement{Version: int64(v), Base: base, Nonce: make([]byte, 16), CreatedAt: "2026-12-08T10:00:00Z",
			Title: fmt.Sprint("version ", v), ConsentRule: agreement.RuleUnanimous}
		for i := 0; i < k; i++ {
			a.Participants = append(a.Participants, agreement.Participant{Actor: didOf(key(fmt.Sprint("p", i))), Role: "member"})
		}
		val := a.Value()
		out = append(out, val)
		base = agreement.VersionID(val)
	}
	return out
}

// signedVersion returns the bundle of the last element of versions, with
// the earlier ones as lineage and every participant's consent.
func signedVersion(versions []canonical.Value) canonical.Value {
	agr := versions[len(versions)-1]
	lineage := versions[:len(versions)-1]
	var cs []canonical.Value
	ps, _ := agr.Get("participants")
	for i := range ps.Elems {
		sk := key(fmt.Sprint("p", i))
		c := agreement.NewVersionConsent(agr, lineage, didOf(sk), "member", "2026-12-08T10:05:00Z")
		cs = append(cs, agreement.Sign(c.Value(), sk))
	}
	b := agreement.Bundle(agr, cs...)
	if len(lineage) > 0 {
		b = agreement.WithLineage(b, lineage)
	}
	return b
}

func TestVerifyAmendments(t *testing.T) {
	vs := chainOf(32, 2)
	for _, n := range []int{1, 2, 3, 32} {
		r := mustVerify(t, signedVersion(vs[:n]))
		checkConsistent(t, r)
		if r.Verdict != Valid || *r.VersionID != agreement.VersionID(vs[n-1]) || *r.AgreementID != agreement.VersionID(vs[0]) ||
			!reflect.DeepEqual(r.Lineage, agreement.LineageIDs(vs[:n-1])) || len(r.DependsOn) != 0 || r.DependsOn == nil {
			t.Fatalf("version %d: %+v", n, r)
		}
	}
	// A consent to version 2 that names the version_id as agreement_id.
	v2 := vs[1]
	sk := key("p0")
	bad := agreement.NewConsent(v2, didOf(sk), "member", "2026-12-08T10:05:00Z") // agreement_id = version_id
	b := signedVersion(vs[:2])
	cs, _ := b.Get("consents")
	cs.Elems[0] = agreement.Sign(bad.Value(), sk)
	b.Set("consents", cs)
	if r := mustVerify(t, b); r.Verdict != Invalid || *r.Error != EWrongAgreement {
		t.Fatalf("consent with agreement_id = version_id: %+v", r)
	}
}

// TestLineageSteps covers A7.1–A7.5 and their order on hand-built
// lineages, through Verify.
func TestLineageSteps(t *testing.T) {
	vs := chainOf(3, 2)
	v1, v2, v3 := vs[0], vs[1], vs[2]
	other := chainOf(1, 3)[0] // another version 1
	vid := agreement.VersionID
	mod := func(v canonical.Value, name string, x canonical.Value) canonical.Value {
		c := v.Clone()
		c.Set(name, x)
		return c
	}
	relink := func(v canonical.Value, base canonical.Value) canonical.Value {
		return mod(v, "base", canonical.String(vid(base)))
	}
	// A version 2 that drops participant p1 of version 1.
	member := func(name string) canonical.Value {
		return canonical.Object(canonical.M("actor", canonical.String(didOf(key(name)))), canonical.M("role", canonical.String("member")))
	}
	dropped := mod(v2, "participants", canonical.Array(member("p0"), member("p9")))
	selfDep := mod(v2, "depends_on", canonical.Array(canonical.Object(canonical.M("agreement", canonical.String(vid(v1))))))
	pinnedSelf := mod(v3, "depends_on", canonical.Array(canonical.Object(
		canonical.M("agreement", canonical.String("sha256:"+strings.Repeat("0", 64))), canonical.M("version", canonical.String(vid(v2))))))
	otherDep := mod(v2, "depends_on", canonical.Array(canonical.Object(
		canonical.M("agreement", canonical.String(vid(other))), canonical.M("version", canonical.String(vid(v1))))))
	unknownMember := mod(v1, "extra", canonical.Int(1))
	for _, tc := range []struct {
		name    string
		agr     canonical.Value
		lineage []canonical.Value // nil: no lineage member
		present bool
		want    string // "" VALID inputs at the lineage level (consents missing)
	}{
		{"version 1, empty lineage", v1, nil, true, ""},
		{"version 1, absent lineage", v1, nil, false, ""},
		{"version 1 with a lineage", v1, []canonical.Value{other}, true, ELineage},
		{"version 2, extra element", v2, []canonical.Value{v1, other}, true, ELineage},
		{"version 2, absent lineage", v2, nil, false, ELineageMissing},
		{"version 3, one element", v3, []canonical.Value{v1}, true, ELineageMissing},
		{"version 2, wrong base", relink(v2, other), []canonical.Value{v1}, true, ELineage},
		{"version 2, lineage of another version 1", v2, []canonical.Value{other}, true, ELineage},
		{"version 3, wrong order", v3, []canonical.Value{v2, v1}, true, ELineage},
		{"version 3, element version 1 twice", v3, []canonical.Value{v1, v1}, true, ELineage},
		{"version 3, broken inner link", v3, []canonical.Value{v1, relink(v2, other)}, true, ELineage},
		{"element failing A1", v2, []canonical.Value{unknownMember}, true, ESchema},
		{"element failing A1 before a wrong base", relink(v2, other), []canonical.Value{unknownMember}, true, ESchema},
		{"dropped participant", dropped, []canonical.Value{v1}, true, EParticipantDropped},
		{"dropped participant before self-dependency", mod(dropped, "depends_on", canonical.Array(canonical.Object(canonical.M("agreement", canonical.String(vid(v1)))))), []canonical.Value{v1}, true, EParticipantDropped},
		{"self-dependency", selfDep, []canonical.Value{v1}, true, EDependency},
		{"pinned own lineage version", pinnedSelf, []canonical.Value{v1, v2}, true, EDependency},
		{"dependency on another agreement pinning a lineage version", otherDep, []canonical.Value{v1}, true, EDependency},
	} {
		b := agreement.Bundle(tc.agr)
		if tc.present {
			b = agreement.WithLineage(b, tc.lineage)
		}
		r := mustVerify(t, b)
		checkConsistent(t, r)
		got := ""
		if r.Error != nil && *r.Error != EConsentMissing {
			got = *r.Error
		}
		if got != tc.want {
			t.Errorf("%s: %s %v, want %q", tc.name, r.Verdict, got, tc.want)
		}
	}
	// B2: a lineage that is not an array, or of 32 elements.
	if r := mustVerify(t, set(agreement.Bundle(v2), "lineage", canonical.Object())); *r.Error != ESchema {
		t.Fatalf("lineage object: %+v", r)
	}
	long := make([]canonical.Value, 32)
	for i := range long {
		long[i] = v1
	}
	if r := mustVerify(t, agreement.WithLineage(agreement.Bundle(v2), long)); *r.Error != ESchema {
		t.Fatalf("lineage of 32: %+v", r)
	}
}

func TestCheckAgreementM4Schema(t *testing.T) {
	v1 := chainOf(1, 2)[0]
	h := func(i int) canonical.Value { return canonical.String(fmt.Sprintf("sha256:%064x", i)) }
	dep := func(a canonical.Value, v ...canonical.Value) canonical.Value {
		o := canonical.Object(canonical.M("agreement", a))
		if len(v) > 0 {
			o.Set("version", v[0])
		}
		return o
	}
	deps := func(n int) canonical.Value {
		out := make([]canonical.Value, n)
		for i := range out {
			out[i] = dep(h(i))
		}
		return canonical.Array(out...)
	}
	res := func(versions canonical.Value, outcome string, instruments ...canonical.Value) canonical.Value {
		o := canonical.Object(canonical.M("versions", versions), canonical.M("outcome", canonical.String(outcome)))
		if len(instruments) > 0 {
			o.Set("instruments", instruments[0])
		}
		return o
	}
	hs := func(ids ...int) canonical.Value {
		out := make([]canonical.Value, len(ids))
		for i, id := range ids {
			out[i] = h(id)
		}
		return canonical.Array(out...)
	}
	seq := func(n int) canonical.Value {
		out := make([]canonical.Value, n)
		for i := range out {
			out[i] = h(i)
		}
		return canonical.Array(out...)
	}
	for _, tc := range []struct {
		name string
		agr  canonical.Value
		want bool
	}{
		{"version 1", v1, true},
		{"version 32 with base", set(set(v1, "version", canonical.Int(32)), "base", h(1)), true},
		{"version 33", set(set(v1, "version", canonical.Int(33)), "base", h(1)), false},
		{"version 0", set(v1, "version", canonical.Int(0)), false},
		{"version 1 with base", set(v1, "base", h(1)), false},
		{"version 2 without base", set(v1, "version", canonical.Int(2)), false},
		{"base not a hashref", set(set(v1, "version", canonical.Int(2)), "base", canonical.String("x")), false},
		{"depends_on one entry", set(v1, "depends_on", deps(1)), true},
		{"depends_on pinned", set(v1, "depends_on", canonical.Array(dep(h(1), h(2)))), true},
		{"depends_on 16", set(v1, "depends_on", deps(16)), true},
		{"depends_on 17", set(v1, "depends_on", deps(17)), false},
		{"depends_on empty", set(v1, "depends_on", canonical.Array()), false},
		{"depends_on unsorted", set(v1, "depends_on", canonical.Array(dep(h(2)), dep(h(1)))), false},
		{"depends_on duplicate agreement", set(v1, "depends_on", canonical.Array(dep(h(1)), dep(h(1), h(3)))), false},
		{"depends_on unknown member", set(v1, "depends_on", canonical.Array(set(dep(h(1)), "note", canonical.String("x")))), false},
		{"depends_on version not a hashref", set(v1, "depends_on", canonical.Array(dep(h(1), canonical.String("x")))), false},
		{"depends_on entry not an object", set(v1, "depends_on", canonical.Array(h(1))), false},
		{"resolves", set(v1, "resolves", res(hs(1, 2), agreement.OutcomeException)), true},
		{"resolves with instruments", set(v1, "resolves", res(hs(1, 2), agreement.OutcomeAmendment, hs(3))), true},
		{"resolves 16 versions", set(v1, "resolves", res(seq(16), agreement.OutcomeTermination)), true},
		{"resolves 17 versions", set(v1, "resolves", res(seq(17), agreement.OutcomeTermination)), false},
		{"resolves one version", set(v1, "resolves", res(hs(1), agreement.OutcomeException)), false},
		{"resolves unsorted versions", set(v1, "resolves", res(hs(2, 1), agreement.OutcomeException)), false},
		{"resolves unknown outcome", set(v1, "resolves", res(hs(1, 2), "waiver")), false},
		{"resolves empty instruments", set(v1, "resolves", res(hs(1, 2), agreement.OutcomeException, canonical.Array())), false},
		{"resolves unsorted instruments", set(v1, "resolves", res(hs(1, 2), agreement.OutcomeException, hs(4, 3))), false},
		{"resolves 17 instruments", set(v1, "resolves", res(hs(1, 2), agreement.OutcomeException, seq(17))), false},
		{"resolves unknown member", set(v1, "resolves", set(res(hs(1, 2), agreement.OutcomeException), "note", canonical.String("x"))), false},
		{"resolves missing outcome", set(v1, "resolves", canonical.Object(canonical.M("versions", hs(1, 2)))), false},
	} {
		pa, ok := checkAgreement(tc.agr, false)
		if ok != tc.want {
			t.Errorf("%s: checkAgreement ok = %v, want %v", tc.name, ok, tc.want)
		}
		if ok && tc.name == "depends_on pinned" && !reflect.DeepEqual(pa.dependsOn, []Dependency{{Agreement: h(1).Str, Version: h(2).Str}}) {
			t.Errorf("parsed depends_on %+v", pa.dependsOn)
		}
	}
	for _, o := range agreement.Outcomes {
		if _, ok := checkAgreement(set(v1, "resolves", res(hs(1, 2), o)), false); !ok {
			t.Errorf("outcome %q rejected", o)
		}
	}
}

// TestDependsOnEcho checks that depends_on is reported exactly (RFC-0004
// §9.3), including on INDETERMINATE results that reached A7.5.
func TestDependsOnEcho(t *testing.T) {
	a := agreement.Agreement{Version: 1, Nonce: make([]byte, 16), CreatedAt: "2026-12-08T10:00:00Z", Title: "t",
		ConsentRule:  agreement.RuleUnanimous,
		Participants: []agreement.Participant{{Actor: didOf(key("p0")), Role: "member"}, {Actor: didOf(key("p1")), Role: "member"}},
		DependsOn: []agreement.Dependency{{Agreement: fmt.Sprintf("sha256:%064x", 1)},
			{Agreement: fmt.Sprintf("sha256:%064x", 2), Version: fmt.Sprintf("sha256:%064x", 3)}}}
	r := mustVerify(t, agreement.Bundle(a.Value()))
	want := []Dependency{{Agreement: fmt.Sprintf("sha256:%064x", 1)}, {Agreement: fmt.Sprintf("sha256:%064x", 2), Version: fmt.Sprintf("sha256:%064x", 3)}}
	if r.Verdict != Indeterminate || !reflect.DeepEqual(r.DependsOn, want) {
		t.Fatalf("%+v", r)
	}
}

// TestDelegatedAmendmentConsent checks C13 end to end: an amendment needs
// an exact agreements caveat on the root of the chain.
func TestDelegatedAmendmentConsent(t *testing.T) {
	vs := chainOf(2, 2)
	v1, v2 := vs[0], vs[1]
	principal, agentA, agentB := key("p0"), key("agent-a"), key("agent-b")
	counterparties := []string{didOf(key("p1"))}
	// link issues a check=none delegation; cp adds the counterparties caveat.
	link := func(issuer, audience ed25519.PrivateKey, agreements []string, cp bool, delegate int64, parent string) canonical.Value {
		d := authority.Delegation{Issuer: didOf(issuer), Audience: didOf(audience), Nonce: make([]byte, 16),
			Actions: []string{authority.ActionConsent}, Roles: []string{"member"}, Agreements: agreements,
			Delegate: delegate, Parent: parent, NotBefore: "2026-12-08T00:00:00Z", NotAfter: "2026-12-09T00:00:00Z",
			Check: authority.CheckNone}
		if cp {
			d.Counterparties = counterparties
		}
		return authority.SignDelegation(d.Value(), issuer)
	}
	id := func(env canonical.Value) string {
		p, _ := env.Get("payload")
		return authority.DelegationID(p)
	}
	consents := func(leaf canonical.Value, signer ed25519.PrivateKey) []canonical.Value {
		c := agreement.NewVersionConsent(v2, []canonical.Value{v1}, didOf(principal), "member", "2026-12-08T10:05:00Z")
		c.Authority = id(leaf)
		p1 := agreement.NewVersionConsent(v2, []canonical.Value{v1}, didOf(key("p1")), "member", "2026-12-08T10:05:00Z")
		return []canonical.Value{agreement.Sign(c.Value(), signer), agreement.Sign(p1.Value(), key("p1"))}
	}
	vid1, vid2 := agreement.VersionID(v1), agreement.VersionID(v2)
	openRoot := link(principal, agentA, nil, true, 1, "")
	exactRoot := link(principal, agentA, []string{vid2}, false, 1, "")
	for _, tc := range []struct {
		name   string
		chain  []canonical.Value
		signer ed25519.PrivateKey
		want   string
	}{
		{"leaf lists version 1", []canonical.Value{link(principal, agentA, []string{vid1}, false, 0, "")}, agentA, EScope},
		{"leaf lists the amendment", []canonical.Value{link(principal, agentA, []string{vid2}, false, 0, "")}, agentA, ""},
		{"counterparties-only leaf", []canonical.Value{link(principal, agentA, nil, true, 0, "")}, agentA, EScope},
		{"open root, exact child", []canonical.Value{openRoot, link(agentA, agentB, []string{vid2}, true, 0, id(openRoot))}, agentB, EScope},
		{"exact root, exact child", []canonical.Value{exactRoot, link(agentA, agentB, []string{vid2}, false, 0, id(exactRoot))}, agentB, ""},
	} {
		leaf := tc.chain[len(tc.chain)-1]
		b := agreement.WithLineage(agreement.BundleWith(v2, consents(leaf, tc.signer), tc.chain, nil), []canonical.Value{v1})
		r := mustVerify(t, b)
		checkConsistent(t, r)
		got := ""
		if r.Error != nil {
			got = *r.Error
		}
		if got != tc.want {
			t.Errorf("%s: %s %q, want %q", tc.name, r.Verdict, got, tc.want)
		}
		if tc.want == "" && (len(r.Authority) != 1 || len(r.Authority[0].Chain) != len(tc.chain)) {
			t.Errorf("%s: authority %+v", tc.name, r.Authority)
		}
	}
}
