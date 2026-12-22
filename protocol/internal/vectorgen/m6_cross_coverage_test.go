// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
)

// crossContinuity is the one integration vector that is named like a
// continuity vector, since it carries a frozen fixture.
const crossContinuity = "cont-carry-forward-f3-snapshots"

// integrationVector reports whether name is in the README "Required coverage
// for M6 integration" list.
func integrationVector(name string) bool {
	return strings.HasPrefix(name, "x-") || name == crossContinuity
}

// crossCase is one integration vector, with its expected result as the
// members of the JSON object that vector.json holds.
type crossCase struct {
	outcome, at string
	bundle      []byte
	history     vecHistory
	exp         map[string]json.RawMessage
}

func newCrossCase(t *testing.T, name, at, outcome string, bundle []byte, h vecHistory, exp any) crossCase {
	t.Helper()
	raw, err := json.Marshal(exp)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	c := crossCase{outcome: outcome, at: at, bundle: bundle, history: h}
	if err := json.Unmarshal(raw, &c.exp); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return c
}

// changed returns the members in which two expected results differ, in the
// order of candidates, then "other" for any member that it does not name.
func changed(a, b map[string]json.RawMessage, candidates ...string) []string {
	differs := map[string]bool{}
	for k := range a {
		if !bytes.Equal(a[k], b[k]) {
			differs[k] = true
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			differs[k] = true
		}
	}
	var out []string
	for _, k := range candidates {
		if differs[k] {
			out = append(out, k)
			delete(differs, k)
		}
	}
	if len(differs) > 0 {
		out = append(out, "other")
	}
	return out
}

// TestIntegrationCoverage checks the README "Required coverage for M6
// integration" list, both ways: one named vector per item with its outcome;
// and what the items say of each other: which vectors are one bundle and one
// key history at two verification times, which results differ in which
// members, and which inputs are those of another vector.
func TestIntegrationCoverage(t *testing.T) {
	g := newGen()
	agr, neg, req := map[string]crossCase{}, map[string]crossCase{}, map[string]crossCase{}
	for _, v := range g.agreementVectors() {
		if integrationVector(v.name) || v.name == "witness-fresh" || v.name == "cont-carry-forward-f3-witnessed" {
			agr[v.name] = newCrossCase(t, v.name, v.at, verdictCode(v.exp.Verdict, v.exp.Error), v.bundle, v.history, v.exp)
		}
	}
	for _, v := range g.negotiationVectors() {
		if integrationVector(v.name) {
			neg[v.name] = newCrossCase(t, v.name, v.at, verdictCode(v.exp.Verdict, v.exp.Error), v.bundle, v.history, v.exp)
		}
	}
	for _, v := range g.requestVectors() {
		if integrationVector(v.name) {
			req[v.name] = newCrossCase(t, v.name, v.at, verdictCode(v.exp.Verdict, v.exp.Error), v.bundle, v.history, v.exp)
		}
	}
	for _, c := range []struct {
		kind string
		list map[string]string
		got  map[string]crossCase
	}{{"agreement", crossAgreementChecklist, agr}, {"negotiation", crossNegChecklist, neg}, {"request", crossRequestChecklist, req}} {
		for name, want := range c.list {
			if got, ok := c.got[name]; !ok {
				t.Errorf("%s integration checklist: no vector %s", c.kind, name)
			} else if got.outcome != want {
				t.Errorf("%s integration checklist: %s expects %q, checklist says %q", c.kind, name, got.outcome, want)
			}
		}
		for name := range c.got {
			if _, ok := c.list[name]; !ok && integrationVector(name) {
				t.Errorf("%s vector %s is not in the integration checklist", c.kind, name)
			}
		}
	}

	// One bundle and one key history at another verification time. An INVALID
	// result does not change (RFC-0004 §9.1, RFC-0007 §9.1); another one
	// changes in the members listed and in no other: never in identities,
	// key_basis or key_snapshots.
	for _, c := range []struct {
		got       map[string]crossCase
		a, b      string
		differing []string
	}{
		{agr, "x-invalid-duplicate-checkpoint", "x-invalid-duplicate-checkpoint-later", nil},
		{agr, "x-invalid-joint-authority", "x-invalid-joint-authority-later", nil},
		{agr, "x-flip-fresh", "x-flip-stale", []string{"verdict", "error", "state", "missing_consents", "window", "key_freshness"}},
		{agr, "x-flip-stale", "x-flip-stale-before", []string{"key_freshness"}},
		{neg, "x-negotiation-flip-fresh", "x-negotiation-flip-stale", []string{"state", "candidates"}},
		{req, "x-request-flip-fresh", "x-request-flip-stale",
			[]string{"verdict", "error", "authority", "delegation_revocation", "key_revocation", "key_freshness"}},
		{req, "x-request-duplicate-checkpoint", "x-request-duplicate-checkpoint-later", nil},
	} {
		x, y := c.got[c.a], c.got[c.b]
		if !bytes.Equal(x.bundle, y.bundle) || !reflect.DeepEqual(x.history, y.history) || x.at == y.at {
			t.Errorf("%s and %s are not one input at two verification times", c.a, c.b)
		}
		if got := changed(x.exp, y.exp, c.differing...); !reflect.DeepEqual(got, c.differing) {
			t.Errorf("%s and %s differ in %v, want %v", c.a, c.b, got, c.differing)
		}
	}

	// The two conflicts of two identities: each vector meets one more note
	// before those of the vector above it, and only the first noted reason
	// changes.
	ladder := []string{"x-conflicts-snapshot-first", "x-conflicts-witness-first", "x-conflicts-status-first",
		"x-conflicts-checkpoint-alg-first", "x-conflicts-supplied-event-first"}
	for i, name := range ladder[1:] {
		if got := changed(agr[ladder[i]].exp, agr[name].exp, "error"); !reflect.DeepEqual(got, []string{"error"}) {
			t.Errorf("%s and %s differ in %v, want [error]", ladder[i], name, got)
		}
	}

	// The inputs and results of other vectors.
	if fresh := agr["witness-fresh"]; !bytes.Equal(fresh.bundle, agr["x-invalid-joint-authority"].bundle) || fresh.outcome != "VALID" ||
		len(fresh.history.logs)+len(fresh.history.snapshots) > 0 {
		t.Error("x-invalid-joint-authority: not the bundle of witness-fresh, or that vector is not VALID on its own")
	}
	inline, snapshots := agr["cont-carry-forward-f3-witnessed"], agr[crossContinuity]
	if got := changed(inline.exp, snapshots.exp, "key_snapshots"); !reflect.DeepEqual(got, []string{"key_snapshots"}) {
		t.Errorf("%s and cont-carry-forward-f3-witnessed differ in %v, want [key_snapshots]", crossContinuity, got)
	}
	b, err := canonical.Parse(inline.bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pretty(del(b, "key_events")), snapshots.bundle) || inline.at != snapshots.at {
		t.Errorf("%s: not the bundle of cont-carry-forward-f3-witnessed without key_events", crossContinuity)
	}
}

// crossAgreementChecklist maps each agreement/ item of the README "Required
// coverage for M6 integration" list to its verdict and error code.
var crossAgreementChecklist = map[string]string{
	// Two identities, one of each kind, and two kinds of conflict (X4).
	"x-snapshot-and-witnesses":         "VALID",
	"x-conflicts-snapshot-first":       "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"x-conflicts-witness-first":        "INDETERMINATE E_KEY_STATE_CONFLICT",
	"x-conflicts-status-first":         "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"x-conflicts-checkpoint-alg-first": "INDETERMINATE E_UNSUPPORTED_ALG",
	"x-conflicts-supplied-event-first": "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	"x-conflicts-one-identity":         "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	// The verification time (X11).
	"x-invalid-duplicate-checkpoint":       "INVALID E_DUPLICATE_CHECKPOINT",
	"x-invalid-duplicate-checkpoint-later": "INVALID E_DUPLICATE_CHECKPOINT",
	"x-invalid-joint-authority":            "INVALID E_KEL_AUTHORITY",
	"x-invalid-joint-authority-later":      "INVALID E_KEL_AUTHORITY",
	"x-flip-fresh":                         "VALID",
	"x-flip-stale":                         "INDETERMINATE E_KEY_STATE_STALE",
	"x-flip-stale-before":                  "INDETERMINATE E_KEY_STATE_STALE",
	// Continuity, witnesses and key snapshots in one run.
	crossContinuity: "VALID",
}

// crossNegChecklist maps each negotiation/ item of the README "Required
// coverage for M6 integration" list to its verdict and error code.
var crossNegChecklist = map[string]string{
	"x-negotiation-conflicts":  "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"x-negotiation-flip-fresh": "VALID",
	"x-negotiation-flip-stale": "VALID",
}

// crossRequestChecklist maps each request/ item of the README "Required
// coverage for M6 integration" list to its verdict and error code.
var crossRequestChecklist = map[string]string{
	"x-request-conflicts":                  "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"x-request-bound-conflicts":            "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"x-request-flip-fresh":                 "VALID",
	"x-request-flip-stale":                 "INDETERMINATE E_KEY_STATE_STALE",
	"x-request-duplicate-checkpoint":       "INVALID E_DUPLICATE_CHECKPOINT",
	"x-request-duplicate-checkpoint-later": "INVALID E_DUPLICATE_CHECKPOINT",
}
