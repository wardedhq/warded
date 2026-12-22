// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
)

// TestContinuityCoverage checks the parts of the README "Required
// coverage for M6 continuity" list that can be checked mechanically: one
// named vector per item, both ways; the fixture member of the
// descriptors; and the labels of the VALID agreement vectors, where
// warded/0.7 appears only as the label of lineage elements that are frozen
// fixtures, byte for byte (RFC-0004 §4.1.1 S5).
func TestContinuityCoverage(t *testing.T) {
	g := newGen()
	fixtures := map[string]fixture{}
	byBytes := map[string]bool{}
	for _, f := range []fixture{g.fx.F1, g.fx.F2, g.fx.F3, g.fx.F4, g.fx.F5} {
		fixtures[fixtureRef(f.name)] = f
		byBytes[string(f.bytes)] = true
	}
	check := func(kind string, list, got map[string]string) {
		for name, want := range list {
			code, ok := got[name]
			if !ok {
				t.Errorf("%s continuity checklist: no vector %s", kind, name)
				continue
			}
			if code != want {
				t.Errorf("%s continuity checklist: %s expects %q, checklist says %q", kind, name, code, want)
			}
		}
		for name := range got {
			if _, ok := list[name]; !ok {
				t.Errorf("%s vector %s is not in the continuity checklist", kind, name)
			}
		}
	}

	// Agreements.
	got := map[string]string{}
	for _, v := range g.agreementVectors() {
		if !strings.HasPrefix(v.name, "cont-") {
			if v.fixture != "" {
				t.Errorf("%s: fixture member outside the continuity vectors", v.name)
			}
			continue
		}
		got[v.name] = verdictCode(v.exp.Verdict, v.exp.Error)
		if v.fixture != "" {
			f, ok := fixtures[v.fixture]
			switch {
			case !ok:
				t.Errorf("%s: unknown fixture %s", v.name, v.fixture)
			case v.exp.AgreementID == nil || *v.exp.AgreementID != f.aid:
				t.Errorf("%s: agreement_id is not the one recorded for %s", v.name, v.fixture)
			case !contains(v.exp.Lineage, f.vid):
				t.Errorf("%s: lineage does not contain vid(%s)", v.name, f.name)
			}
		}
		if v.exp.Verdict != "VALID" {
			continue
		}
		if len(v.exp.Lineage) > 0 && v.fixture == "" {
			t.Errorf("%s: a VALID carry-forward names no fixture", v.name)
		}
		b, err := canonical.Parse(v.bundle)
		if err != nil {
			t.Errorf("%s: %v", v.name, err)
			continue
		}
		if lin, ok := b.Get("lineage"); ok {
			for _, el := range lin.Elems {
				if s, _ := el.Get("spec"); s.Str == agreement.Spec {
					continue
				}
				if !byBytes[string(canonical.Encode(el))] {
					t.Errorf("%s: a lineage element labelled warded/0.7 is not a frozen fixture", v.name)
				}
			}
		}
		if bytes.Contains(canonical.Encode(del(b, "lineage")), []byte(`"warded/0.7"`)) {
			t.Errorf("%s: warded/0.7 outside the lineage", v.name)
		}
	}
	check("agreement", contAgreementChecklist, got)

	// Negotiations.
	got = map[string]string{}
	for _, v := range g.negotiationVectors() {
		if !strings.HasPrefix(v.name, "cont-") {
			if v.fixture != "" {
				t.Errorf("%s: fixture member outside the continuity vectors", v.name)
			}
			continue
		}
		got[v.name] = verdictCode(v.exp.Verdict, v.exp.Error)
		if v.fixture == "" {
			continue
		}
		f, ok := fixtures[v.fixture]
		if !ok {
			t.Errorf("%s: unknown fixture %s", v.name, v.fixture)
			continue
		}
		found := false
		for _, c := range v.exp.Candidates {
			found = found || (c.AgreementID != nil && *c.AgreementID == f.aid)
		}
		for _, c := range v.exp.Conflicts {
			for _, s := range c.Subjects {
				found = found || (s.AgreementID != nil && *s.AgreementID == f.aid)
			}
		}
		if !found {
			t.Errorf("%s: no candidate or subject with the agreement_id recorded for %s", v.name, v.fixture)
		}
	}
	check("negotiation", contNegChecklist, got)

	// Requests.
	got = map[string]string{}
	for _, v := range g.requestVectors() {
		if strings.HasPrefix(v.name, "cont-") {
			got[v.name] = verdictCode(v.exp.Verdict, v.exp.Error)
		}
	}
	check("request", contRequestChecklist, got)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// contAgreementChecklist maps each agreement item of the README "Required
// coverage for M6 continuity" list to its verdict and error code.
var contAgreementChecklist = map[string]string{
	// Carry-forwards (RFC-0004 §4.1, A7.2, §10.2).
	"cont-carry-forward-f1":              "VALID",
	"cont-carry-forward-f2":              "VALID",
	"cont-carry-forward-f1-changed":      "VALID",
	"cont-carry-forward-v3-mixed-labels": "VALID",
	"cont-carry-forward-f3-warded":       "VALID",
	"cont-carry-forward-f4-resolves":     "VALID",
	"cont-carry-forward-f5-majority":     "VALID",
	"cont-depends-on-f4":                 "VALID",
	"cont-carry-forward-f3-rotated":      "VALID",
	"cont-carry-forward-longest":         "VALID",
	// Carry-forwards with witnessed participants (X6; RFC-0004 C9b), the
	// last with their key events in supplied key snapshots
	// (TestIntegrationCoverage).
	"cont-carry-forward-f3-witnessed":       "VALID",
	"cont-carry-forward-f3-witnessed-stale": "INDETERMINATE E_KEY_STATE_STALE",
	crossContinuity:                         "VALID",
	// Delegated consent to a carry-forward (RFC-0003 §7.3).
	"cont-carry-forward-f1-delegated":                     "VALID",
	"cont-carry-forward-f1-delegated-old-version":         "INVALID E_SCOPE",
	"cont-carry-forward-f1-delegated-counterparties-root": "INVALID E_SCOPE",
	// Labels outside the continuity set and lineage element checks (A1 in
	// continuity mode, A2–A5).
	"cont-element-spec-0-9":              "INVALID E_SCHEMA",
	"cont-element-spec-0-70":             "INVALID E_SCHEMA",
	"cont-element-spec-capitalized":      "INVALID E_SCHEMA",
	"cont-element-spec-trailing-space":   "INVALID E_SCHEMA",
	"cont-element-spec-number":           "INVALID E_SCHEMA",
	"cont-element-spec-absent":           "INVALID E_SCHEMA",
	"cont-element-unknown-member":        "INVALID E_SCHEMA",
	"cont-element-duplicate-participant": "INVALID E_DUPLICATE_PARTICIPANT",
	"cont-element-bad-key":               "INVALID E_KEY",
	"cont-element-unknown-author":        "INVALID E_UNKNOWN_PARTICIPANT",
	"cont-element-validity":              "INVALID E_VALIDITY",
	// Label order and hash binding (A7.2, A7.3).
	"cont-lineage-label-regression":          "INVALID E_LINEAGE",
	"cont-lineage-label-regression-dropped":  "INVALID E_LINEAGE",
	"cont-element-order-spec-before-version": "INVALID E_SCHEMA",
	"cont-element-relabelled-0-8":            "INVALID E_LINEAGE",
	// What continuity does not cover.
	"cont-agreement-f1-current-mode":                   "INVALID E_SCHEMA",
	"cont-f1-original-bundle":                          "INDETERMINATE E_UNSUPPORTED_SPEC",
	"cont-carry-forward-f1-old-consents":               "INVALID E_SCHEMA",
	"cont-carry-forward-f1-consents-name-f1":           "INVALID E_WRONG_AGREEMENT",
	"cont-carry-forward-f1-delegation-0-7":             "INVALID E_SCHEMA",
	"cont-carry-forward-f1-replaced-actor":             "INVALID E_PARTICIPANT_DROPPED",
	"cont-carry-forward-f1-no-lineage":                 "INDETERMINATE E_LINEAGE_MISSING",
	"cont-carry-forward-f1-depends-on-own-agreement":   "INVALID E_DEPENDENCY",
	"cont-carry-forward-f1-depends-on-lineage-version": "INVALID E_DEPENDENCY",
}

// contNegChecklist maps each negotiation item of the README "Required
// coverage for M6 continuity" list to its verdict and error code.
var contNegChecklist = map[string]string{
	"cont-proposed-f1-original-bundle":          "VALID",
	"cont-proposed-f1-original-bundle-rejected": "VALID",
	"cont-proposed-f1-relabelled-bundle":        "VALID",
	"cont-proposed-carry-forward-origin":        "VALID",
	"cont-event-spec-0-7":                       "INVALID E_SCHEMA",
	"cont-conflict-f1-f4":                       "VALID",
	"cont-conflict-f1-f4-resolved":              "VALID",
	"cont-conflict-f1-f4-amendment":             "VALID",
	"cont-conflict-resolution-0-7":              "VALID",
	"cont-proposed-0-7-over-0-8":                "VALID",
	"cont-conflict-subject-0-6":                 "VALID",
	"cont-negotiation-warded-0-7":               "INDETERMINATE E_UNSUPPORTED_SPEC",
	// A self-dependent warded/0.7 agreement in Structure (RFC-0004 A7.5;
	// ADR-0011, clarification 1).
	"cont-proposed-0-7-depends-on-own-agreement":   "VALID",
	"cont-proposed-0-7-depends-on-lineage-version": "VALID",
}

// contRequestChecklist maps each request item of the README "Required
// coverage for M6 continuity" list to its verdict and error code.
var contRequestChecklist = map[string]string{
	"cont-bound-carry-forward":             "VALID",
	"cont-bound-f1-original-bundle":        "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"cont-bound-f1-carry-forward-embedded": "INVALID E_AGREEMENT",
	"cont-request-spec-0-7":                "INVALID E_SCHEMA",
	"cont-request-bundle-warded-0-7":       "INDETERMINATE E_UNSUPPORTED_SPEC",
}
