// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/negotiation"
)

func TestLessKey(t *testing.T) {
	for _, tc := range []struct {
		a, b []string
		want bool
	}{
		{[]string{"a", "b"}, []string{"a", "c"}, true},
		{[]string{"a", "c"}, []string{"a", "b"}, false},
		{[]string{"a", "b"}, []string{"a", "b", "c"}, true}, // a proper prefix sorts first
		{[]string{"a", "b", "c"}, []string{"a", "b"}, false},
		{[]string{"a", "b", "c"}, []string{"b", "c"}, true}, // first element decides
		{[]string{"a", "b"}, []string{"a", "b"}, false},
		// Element-wise, not by concatenation: "ab"+"c" < "a"+"bd" as strings
		// would compare differently from the elements.
		{[]string{"ab", "c"}, []string{"a", "bd"}, false},
	} {
		if got := lessKey(tc.a, tc.b); got != tc.want {
			t.Errorf("lessKey(%v, %v) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// agreementOf builds a version 1 among the named verifier test keys.
func agreementOf(nonce byte, resolves *agreement.Resolution, names ...string) canonical.Value {
	a := agreement.Agreement{Version: 1, Nonce: bytes.Repeat([]byte{nonce}, 16), CreatedAt: "2026-12-08T10:00:00Z",
		Title: "t", ConsentRule: agreement.RuleUnanimous, Resolves: resolves}
	for _, n := range names {
		a.Participants = append(a.Participants, agreement.Participant{Actor: didOf(key(n)), Role: "member"})
	}
	return a.Value()
}

// consented returns the bundle of agr with the consents of the named
// participants.
func consented(agr canonical.Value, names ...string) canonical.Value {
	var cs []canonical.Value
	for _, n := range names {
		cs = append(cs, agreement.Sign(agreement.NewConsent(agr, didOf(key(n)), "member", "2026-12-08T10:05:00Z").Value(), key(n)))
	}
	return agreement.Bundle(agr, cs...)
}

func TestStructure(t *testing.T) {
	vs := chainOf(2, 2)
	v1, v2 := vs[0], vs[1]
	el := func(agr canonical.Value, lineage ...canonical.Value) canonical.Value {
		b := agreement.Bundle(agr)
		if lineage != nil {
			b = agreement.WithLineage(b, lineage)
		}
		return b
	}
	st := structureOf(el(v2, v1))
	if st.participants == nil || *st.version != 2 || *st.agreementID != agreement.VersionID(v1) ||
		!reflect.DeepEqual(st.lineage, []string{agreement.VersionID(v1)}) {
		t.Fatalf("amendment: %+v", st)
	}
	// Lineage missing: participants and version, no agreement_id.
	if st := structureOf(el(v2)); st.participants == nil || *st.version != 2 || st.agreementID != nil || st.lineage != nil {
		t.Fatalf("missing lineage: %+v", st)
	}
	// A lineage that is not an array: no agreement_id.
	if st := structureOf(set(el(v2), "lineage", canonical.Object())); st.participants == nil || st.agreementID != nil {
		t.Fatalf("lineage not an array: %+v", st)
	}
	// The bundle spec, consents and an unknown bundle member are not read.
	b := set(set(el(v2, v1), "spec", canonical.String("warded/0.6")), "x", canonical.Int(1))
	if st := structureOf(b); st.agreementID == nil {
		t.Fatalf("bundle members read: %+v", st)
	}
	// An agreement failing A1: everything null.
	if st := structureOf(el(set(v1, "spec", canonical.String("warded/0.4")))); st.participants != nil || st.version != nil || st.agreementID != nil {
		t.Fatalf("A1 failure: %+v", st)
	}
}

// TestConflicts runs small declared conflicts through VerifyNegotiation:
// a declaration, its resolution, a missing subject and an outsider.
func TestConflicts(t *testing.T) {
	f := newNegFixture() // founders p0, p1
	A := agreementOf(1, nil, "p0", "p1")
	B := agreementOf(2, nil, "p0", "p2")
	key2 := negotiation.SortedIDs([]string{agreement.VersionID(A), agreement.VersionID(B)})
	R := agreementOf(3, &agreement.Resolution{Versions: key2, Outcome: agreement.OutcomeException}, "p0", "p1", "p2")
	j0 := f.ev("p0", negotiation.Event{Kind: negotiation.KindJoin})
	j1 := f.ev("p1", negotiation.Event{Kind: negotiation.KindJoin})
	pB := f.ev("p1", negotiation.Event{Kind: negotiation.KindPropose, Agreement: agreement.VersionID(B)}, j0, j1)
	d := f.ev("p0", negotiation.Event{Kind: negotiation.KindDeclareConflict, Versions: key2}, pB)
	pR := f.ev("p0", negotiation.Event{Kind: negotiation.KindPropose, Agreement: agreement.VersionID(R)}, d)
	bA, bB, bR := agreement.Bundle(A), consented(B, "p0", "p2"), consented(R, "p0", "p1", "p2")

	r := f.verify(t, []fixEvent{j0, j1, pB, d}, []canonical.Value{bA, bB})
	if r.Verdict != Valid || len(r.Conflicts) != 1 || len(r.IgnoredAgreements) != 0 || len(r.Candidates) != 1 {
		t.Fatalf("declaration: %+v", r)
	}
	c := r.Conflicts[0]
	affected := negotiation.SortedIDs([]string{didOf(key("p0")), didOf(key("p1")), didOf(key("p2"))})
	if !reflect.DeepEqual(c.Versions, key2) || !reflect.DeepEqual(c.Affected, affected) || c.Status != ConflictUnresolved ||
		len(c.Resolutions) != 0 || !reflect.DeepEqual(c.Declarations, []string{d.id}) || c.Subjects[0].AgreementID == nil {
		t.Fatalf("conflict: %+v", c)
	}
	// The resolution, consented by every affected actor and in force.
	r = f.verify(t, []fixEvent{j0, j1, pB, d, pR}, []canonical.Value{bA, bB, bR})
	c = r.Conflicts[0]
	if len(c.Resolutions) != 1 || !c.Resolutions[0].Effective || c.Status != ConflictResolved ||
		len(c.Resolutions[0].MissingAffected) != 0 || r.Candidates[0].Status != StatusUnattributed ||
		r.Candidates[1].Status != StatusUnattributed {
		t.Fatalf("resolved: %+v", r)
	}
	// Without A's content: affected null, the resolution is not effective,
	// the verdict is unchanged.
	r = f.verify(t, []fixEvent{j0, j1, pB, d, pR}, []canonical.Value{bB, bR})
	c = r.Conflicts[0]
	if r.Verdict != Valid || c.Affected != nil || c.Status != ConflictUnresolved || c.Resolutions[0].MissingAffected != nil ||
		c.Resolutions[0].Effective {
		t.Fatalf("missing subject: %+v", r)
	}
	// An outsider's declaration is inert; its subject is ignored.
	out := f.ev("p5", negotiation.Event{Kind: negotiation.KindDeclareConflict, Versions: key2}, pB)
	r = f.verify(t, []fixEvent{j0, j1, pB, out}, []canonical.Value{bA, bB})
	if len(r.Conflicts) != 0 || len(r.Inert) != 1 || r.Inert[0].Code != ENotMember ||
		!reflect.DeepEqual(r.IgnoredAgreements, []string{agreement.VersionID(A)}) {
		t.Fatalf("outsider: %+v", r)
	}
	// O3: an element named only by a declaration passes; named by nothing
	// it is E_UNREFERENCED_AGREEMENT.
	r = f.verify(t, []fixEvent{j0, j1, pB}, []canonical.Value{bA, bB})
	if r.Verdict != Invalid || *r.Error != EUnreferencedAgreement {
		t.Fatalf("unreferenced subject: %+v", r)
	}
}

// BenchmarkConflictsManySubjects runs step Z5 on its largest input
// shape: one member declares 255 keys of 16 versions that are not
// embedded (4080 subjects), so later_versions must be found without
// scanning every subject for each subject (RFC-0005 §10.4.2, §17 denial
// of service).
func BenchmarkConflictsManySubjects(b *testing.B) {
	f := newNegFixture()
	j0 := f.ev("p0", negotiation.Event{Kind: negotiation.KindJoin})
	events := []fixEvent{j0}
	for i := 0; len(events) < negotiation.MaxEvents; i++ {
		var versions []string
		for k := 0; k < negotiation.MaxVersions; k++ {
			versions = append(versions, fmt.Sprintf("sha256:%064x", i*negotiation.MaxVersions+k))
		}
		events = append(events, f.ev("p0", negotiation.Event{Kind: negotiation.KindDeclareConflict, Versions: versions}, j0))
	}
	input := f.bytes(events, nil)
	for b.Loop() {
		r, err := VerifyNegotiation(input, at)
		if err != nil || r.Verdict != Valid || len(r.Conflicts) != len(events)-1 {
			b.Fatalf("unexpected result: %v %+v", err, r.Verdict)
		}
	}
}
