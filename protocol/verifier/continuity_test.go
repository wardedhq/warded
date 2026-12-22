// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"reflect"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
)

// relabel returns versions with the spec values labels (one per version,
// in order), each base relinked to the version_id of the relabelled
// previous version, as a holder of versions made under those values would
// have them (RFC-0004 §4.1).
func relabel(versions []canonical.Value, labels ...string) []canonical.Value {
	out := make([]canonical.Value, len(versions))
	for i, v := range versions {
		c := set(v, "spec", canonical.String(labels[i]))
		if i > 0 {
			c.Set("base", canonical.String(agreement.VersionID(out[i-1])))
		}
		out[i] = c
	}
	return out
}

// TestCheckAgreementModes checks A1 in current mode (the agreement of a
// bundle) and in continuity mode (a lineage element, RFC-0005 Structure):
// only the spec rule differs, and membership is exact string equality.
func TestCheckAgreementModes(t *testing.T) {
	v1 := chainOf(1, 2)[0]
	for _, tc := range []struct {
		spec                canonical.Value
		current, continuity bool
	}{
		{canonical.String(agreement.Spec), true, true},
		{canonical.String("warded/0.7"), false, true},
		{canonical.String("warded/0.6"), false, false},
		{canonical.String("warded/0.9"), false, false},
		{canonical.String("warded/0.70"), false, false},
		{canonical.String("warded/0.07"), false, false},
		{canonical.String("Warded/0.7"), false, false},
		{canonical.String("warded/0.7 "), false, false},
		{canonical.String(""), false, false},
		{canonical.Int(7), false, false},
		{canonical.Null(), false, false},
	} {
		a := set(v1, "spec", tc.spec)
		if _, ok := checkAgreement(a, false); ok != tc.current {
			t.Errorf("spec %s, current mode: %v", canonical.Encode(tc.spec), ok)
		}
		pa, ok := checkAgreement(a, true)
		if ok != tc.continuity {
			t.Errorf("spec %s, continuity mode: %v", canonical.Encode(tc.spec), ok)
		}
		if ok && pa.spec != tc.spec.Str {
			t.Errorf("spec %s: parsed %q", canonical.Encode(tc.spec), pa.spec)
		}
	}
	// Continuity mode changes nothing else: the current schema applies to
	// an earlier-labelled object (an unknown member is E_SCHEMA).
	if _, ok := checkAgreement(set(set(v1, "spec", canonical.String("warded/0.7")), "extra", canonical.Int(1)), true); ok {
		t.Error("unknown member accepted in continuity mode")
	}
	if pa, _, code := agreementSteps(set(v1, "spec", canonical.Int(7)), true); code != ESchema || pa.spec != "" {
		t.Errorf("non-string spec: %q %q", code, pa.spec)
	}
}

// TestLineageContinuity checks A7.2 over lineages that mix the values of
// the continuity set: elements in continuity mode, the order rule between
// consecutive elements and the final rule against the agreement itself.
func TestLineageContinuity(t *testing.T) {
	const v07, v08 = "warded/0.7", agreement.Spec
	vs := chainOf(4, 2)
	run := func(labels ...string) lineageResult {
		c := relabel(vs[:len(labels)], labels...)
		top := c[len(c)-1]
		// The agreement is read in continuity mode, as RFC-0005 Structure
		// reads it; Verify reads it in current mode (checked below).
		pa, _, code := agreementSteps(top, true)
		if code != "" {
			t.Fatalf("%v: agreement %s", labels, code)
		}
		return lineageSteps(pa, agreement.VersionID(top), c[:len(c)-1])
	}
	for _, tc := range []struct {
		labels []string
		want   string
	}{
		{[]string{v07, v08}, ""},
		{[]string{v07, v07, v08}, ""},
		{[]string{v07, v08, v08}, ""},
		{[]string{v07, v07, v07, v08}, ""},
		{[]string{v08, v08}, ""},
		{[]string{v07, v07}, ""},                 // Structure only: an earlier-labelled agreement over earlier elements
		{[]string{v08, v07, v08}, ELineage},      // step 3: an element earlier than the one before it
		{[]string{v07, v08, v07, v08}, ELineage}, // step 3 at k = 2
		{[]string{v08, v07}, ELineage},           // the final rule: the last element later than the agreement
		{[]string{v07, v08, v07}, ELineage},      // the final rule after a valid prefix
	} {
		got := run(tc.labels...)
		if got.code != tc.want || got.halted {
			t.Errorf("%v: code %q halted %v, want %q", tc.labels, got.code, got.halted, tc.want)
			continue
		}
		if tc.want == "" {
			c := relabel(vs[:len(tc.labels)], tc.labels...)
			if got.agreementID != agreement.VersionID(c[0]) || !reflect.DeepEqual(got.ids, agreement.LineageIDs(c[:len(c)-1])) {
				t.Errorf("%v: agreement_id %s, lineage %v", tc.labels, got.agreementID, got.ids)
			}
		}
	}
	// Element 0 outside the set fails A1 (E_SCHEMA) before element 1,
	// whose wrong version would fail E_LINEAGE.
	c := relabel(vs[:3], "warded/0.9", v07, v08)
	c[1] = set(c[1], "version", canonical.Int(5))
	pa, _, _ := agreementSteps(c[2], false)
	if got := lineageSteps(pa, agreement.VersionID(c[2]), c[:2]); got.code != ESchema {
		t.Errorf("element 0 outside the set: %q", got.code)
	}
	// The order rule (A7.2) comes before the dropped-actor rule (A7.4).
	c = relabel(vs[:3], v08, v07, v08)
	c[2] = set(c[2], "participants", canonical.Array(canonical.Object(
		canonical.M("actor", canonical.String(didOf(key("p0")))), canonical.M("role", canonical.String("member")))))
	pa, _, _ = agreementSteps(c[2], false)
	if got := lineageSteps(pa, agreement.VersionID(c[2]), c[:2]); got.code != ELineage {
		t.Errorf("order before dropped actor: %q", got.code)
	}
}

// TestVerifyCarryForward verifies a warded/0.8 version 2 over a version 1
// labelled warded/0.7, through Verify: VALID, with the agreement_id of the
// earlier-labelled version 1 (RFC-0004 §4.1, §10.2). The agreement of a
// bundle stays in current mode.
func TestVerifyCarryForward(t *testing.T) {
	vs := relabel(chainOf(2, 2), "warded/0.7", agreement.Spec)
	r := mustVerify(t, signedVersion(vs))
	checkConsistent(t, r)
	if r.Verdict != Valid || *r.AgreementID != agreement.VersionID(vs[0]) || !reflect.DeepEqual(r.Lineage, []string{agreement.VersionID(vs[0])}) {
		t.Fatalf("carry-forward: %+v", r)
	}
	// The same version 1 as the agreement of a warded/0.8 bundle: A1 in
	// current mode fails.
	if r := mustVerify(t, signedVersion(vs[:1])); r.Verdict != Invalid || *r.Error != ESchema {
		t.Fatalf("earlier-labelled agreement: %+v", r)
	}
	// Relabelling the element without relinking breaks the hash link
	// (A7.3): the label is inside the version_id.
	b := signedVersion(relabel(chainOf(2, 2), agreement.Spec, agreement.Spec))
	l := relabel(chainOf(1, 2), "warded/0.7")
	b.Set("lineage", canonical.Array(l...))
	if r := mustVerify(t, b); r.Verdict != Invalid || *r.Error != ELineage {
		t.Fatalf("relabelled element: %+v", r)
	}
}

// TestStructureContinuity checks RFC-0005 Structure in continuity mode: an
// earlier-labelled agreement has participants, version and (with its
// lineage) an agreement_id, but its resolves member is not read
// (§10.4.2); an agreement whose last lineage element is later than itself
// has no agreement_id.
func TestStructureContinuity(t *testing.T) {
	el := func(agr canonical.Value, lineage ...canonical.Value) canonical.Value {
		b := agreement.Bundle(agr)
		if lineage != nil {
			b = agreement.WithLineage(b, lineage)
		}
		return b
	}
	res := &agreement.Resolution{Versions: []string{"sha256:" + hex64('1'), "sha256:" + hex64('2')}, Outcome: agreement.OutcomeException}
	r08 := agreementOf(7, res, "p0", "p1")
	if st := structureOf(el(r08)); st.participants == nil || st.resolves == nil {
		t.Fatalf("current value: %+v", st)
	}
	r07 := set(r08, "spec", canonical.String("warded/0.7"))
	if st := structureOf(el(r07)); st.participants == nil || *st.version != 1 || *st.agreementID != agreement.VersionID(r07) || st.resolves != nil {
		t.Fatalf("earlier value: %+v", st)
	}
	vs := relabel(chainOf(2, 2), "warded/0.7", agreement.Spec)
	if st := structureOf(el(vs[1], vs[0])); st.agreementID == nil || *st.agreementID != agreement.VersionID(vs[0]) {
		t.Fatalf("carry-forward: %+v", st)
	}
	back := relabel(chainOf(2, 2), agreement.Spec, "warded/0.7")
	if st := structureOf(el(back[1], back[0])); st.participants == nil || st.agreementID != nil || st.lineage != nil {
		t.Fatalf("element later than the agreement: %+v", st)
	}
	if st := structureOf(el(set(r08, "spec", canonical.String("warded/0.6")))); st.participants != nil {
		t.Fatalf("below the set: %+v", st)
	}
	// Self-dependency (A7.5) reads depends_on only from an agreement
	// carrying the current value: a version 2 whose depends_on names its
	// own agreement_id, or pins an element of its own lineage, has no
	// agreement_id when labelled warded/0.8, and keeps one when labelled
	// warded/0.7, whose depends_on has no effect (RFC-0004 §4.1).
	v1 := relabel(chainOf(1, 2), "warded/0.7")[0]
	for _, dep := range []canonical.Value{
		canonical.Object(canonical.M("agreement", canonical.String(agreement.VersionID(v1)))),
		canonical.Object(canonical.M("agreement", canonical.String("sha256:"+hex64('3'))), canonical.M("version", canonical.String(agreement.VersionID(v1)))),
	} {
		v2 := set(relabel(chainOf(2, 2), "warded/0.7", agreement.Spec)[1], "depends_on", canonical.Array(dep))
		if st := structureOf(el(v2, v1)); st.participants == nil || st.agreementID != nil {
			t.Fatalf("self-dependent warded/0.8 agreement %s: %+v", canonical.Encode(dep), st)
		}
		v2 = set(v2, "spec", canonical.String("warded/0.7"))
		if st := structureOf(el(v2, v1)); st.agreementID == nil || *st.agreementID != agreement.VersionID(v1) {
			t.Fatalf("self-dependent warded/0.7 agreement %s: %+v", canonical.Encode(dep), st)
		}
	}
}

func hex64(c byte) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c
	}
	return string(b)
}
