// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// checkSnapshotIDs enforces the key_snapshots rules of RFC-0002 §7.5 on a
// hand-written expected result: null exactly when identities is null;
// otherwise distinct snapshot_ids in byte order, at most one per report.
func checkSnapshotIDs(t *testing.T, name string, ids []idReport, snapshots []string) {
	t.Helper()
	if (ids == nil) != (snapshots == nil) {
		t.Errorf("%s: key_snapshots must be null exactly when identities is", name)
	}
	if len(snapshots) > len(ids) || !sort.StringsAreSorted(snapshots) {
		t.Errorf("%s: key_snapshots %v with %d reports", name, snapshots, len(ids))
	}
	for i, s := range snapshots {
		if !canonical.IsHashRef(s) || (i > 0 && snapshots[i-1] == s) {
			t.Errorf("%s: key_snapshots %v", name, snapshots)
		}
	}
}

// historyPrefixes are the name prefixes of the vectors of a supplied key
// history and of the reserved names beside it.
var historyPrefixes = []string{"kel-history-", "history-usage-", "kel-key-snapshot"}

// TestSnapshotCoverage checks the README "Required coverage for M6 key
// snapshots" list, both ways: one named vector per item with its outcome,
// and no other vector with a supplied key history but those of
// TestIntegrationCoverage. A usage error expects no result.
func TestSnapshotCoverage(t *testing.T) {
	g := newGen()
	check := func(kind string, list, got map[string]string) {
		t.Helper()
		for name, want := range list {
			if out, ok := got[name]; !ok {
				t.Errorf("%s snapshot checklist: no vector %s", kind, name)
			} else if out != want {
				t.Errorf("%s snapshot checklist: %s expects %q, checklist says %q", kind, name, out, want)
			}
		}
		for name := range got {
			if _, ok := list[name]; !ok {
				t.Errorf("%s vector %s is not in the snapshot checklist", kind, name)
			}
		}
	}
	// add records the outcome of a vector that belongs to the list.
	add := func(got map[string]string, name, category, outcome string, h vecHistory, usageError, unset bool) {
		t.Helper()
		listed := false
		for _, p := range historyPrefixes {
			listed = listed || strings.HasPrefix(name, p)
		}
		supplied := len(h.logs)+len(h.snapshots) > 0
		if !listed && supplied && !integrationVector(name) {
			t.Errorf("%s: a supplied key history outside the snapshot checklist", name)
		}
		if !listed {
			if usageError {
				t.Errorf("%s: a usage error outside the snapshot checklist", name)
			}
			return
		}
		if usageError != (category == categoryUsage) || usageError != strings.HasPrefix(name, "history-usage-") || usageError != unset || (usageError && !supplied) {
			t.Errorf("%s: usage error %v, category %q, expectation unset %v, history %v", name, usageError, category, unset, supplied)
		}
		if usageError {
			outcome = categoryUsage
		}
		got[name] = outcome
	}

	agr := map[string]string{}
	for _, v := range g.agreementVectors() {
		add(agr, v.name, v.category, verdictCode(v.exp.Verdict, v.exp.Error), v.history, v.usageError, reflect.DeepEqual(v.exp, expected{}))
	}
	check("agreement", snapshotAgreementChecklist, agr)
	neg := map[string]string{}
	for _, v := range g.negotiationVectors() {
		add(neg, v.name, v.category, verdictCode(v.exp.Verdict, v.exp.Error), v.history, v.usageError, reflect.DeepEqual(v.exp, negExpected{}))
	}
	check("negotiation", snapshotNegChecklist, neg)
	req := map[string]string{}
	for _, v := range g.requestVectors() {
		add(req, v.name, v.category, verdictCode(v.exp.Verdict, v.exp.Error), v.history, v.usageError, reflect.DeepEqual(v.exp, reqExpected{}))
	}
	check("request", snapshotRequestChecklist, req)

	made := map[string]string{}
	for _, v := range g.snapshotVectors() {
		if _, dup := made[v.name]; dup {
			t.Errorf("duplicate name %s", v.name)
		}
		if v.desc == "" || v.category == "" || v.category == categoryUsage {
			t.Errorf("%s: no description, or category %q", v.name, v.category)
		}
		switch v.entry {
		case entryCheckSnapshot:
			e := v.check
			made[v.name] = verdictCode(e.Verdict, e.Error)
			if (e.Verdict == "VALID") != (e.Error == nil && e.SnapshotID != nil) || (e.Verdict == "INVALID") != (e.Error != nil && e.SnapshotID == nil) {
				t.Errorf("%s: result shape", v.name)
			}
		case entrySnapshot:
			e := v.made
			if e.Error != nil {
				made[v.name] = *e.Error
			} else {
				made[v.name] = "made"
			}
			if (e.Error == nil) != (e.SnapshotID != nil && e.Sequence != nil && v.out != nil) || (e.Error != nil && (e.SnapshotID != nil || e.Sequence != nil || v.out != nil)) {
				t.Errorf("%s: result shape", v.name)
				continue
			}
			if e.Error != nil {
				continue
			}
			// The hand-written snapshot has the snapshot_id and the sequence
			// of the result, and is in canonical form.
			s, err := canonical.Parse(v.out)
			if err != nil {
				t.Errorf("%s: %v", v.name, err)
				continue
			}
			records, _ := s.Get("records")
			if keylog.SnapshotID(s) != *e.SnapshotID || int64(len(records.Elems)) != *e.Sequence+1 || !bytes.Equal(canonical.Encode(s), v.out) {
				t.Errorf("%s: the expected snapshot is not that of the expected result", v.name)
			}
		default:
			t.Errorf("%s: entry %q", v.name, v.entry)
		}
	}
	check("snapshots", snapshotsChecklist, made)
}

// TestBoundSnapshotLists checks that the vectors of boundSnapshots separate
// the two key_snapshots lists of a bound request (RFC-0007 §9.2): neither
// list can be had by copying the other, or by listing whatever was supplied.
func TestBoundSnapshotLists(t *testing.T) {
	g := newGen()
	a, b := keylog.SnapshotID(snapshotOf(g.incs["alice-w"])), keylog.SnapshotID(snapshotOf(g.incs["bob-w"]))
	both := []string{a, b}
	sort.Strings(both)
	want := map[string]struct {
		supplied   int
		top, inner []string
	}{
		"kel-history-bound-snapshots-embedded-only": {1, []string{}, []string{b}},
		"kel-history-bound-snapshots-request-only":  {1, []string{a}, []string{}},
		"kel-history-bound-snapshots-each-own":      {2, []string{a}, []string{b}},
		"kel-history-bound-snapshots-shared":        {2, []string{a}, both},
		"kel-history-bound-snapshots-neither":       {1, []string{}, []string{}},
	}
	seen := 0
	for _, v := range g.requestVectors() {
		w, ok := want[v.name]
		if !ok {
			continue
		}
		seen++
		if len(v.history.snapshots) != w.supplied || len(v.history.logs) != 0 || bytes.Contains(v.bundle, []byte(`"key_events"`)) {
			t.Errorf("%s: other key history than one of %d key snapshots", v.name, w.supplied)
		}
		if v.exp.Agreement == nil || !reflect.DeepEqual(v.exp.KeySnapshots, w.top) || !reflect.DeepEqual(v.exp.Agreement.KeySnapshots, w.inner) {
			t.Errorf("%s: key_snapshots %v, agreement %+v", v.name, v.exp.KeySnapshots, v.exp.Agreement)
		}
	}
	if seen != len(want) {
		t.Errorf("%d vectors, want %d", seen, len(want))
	}
}

// TestHistoryTwins checks the vectors whose point is that a supplied key
// history changes nothing: the result of kel-history-log-equals-inline and
// of the others listed is the result of the bundle that holds the same key
// events.
func TestHistoryTwins(t *testing.T) {
	agr := map[string]agrVector{}
	for _, v := range newGen().agreementVectors() {
		agr[v.name] = v
	}
	for name, inline := range map[string]string{
		"kel-history-log-equals-inline":    "kel-soft-rotation",
		"kel-history-log-two-logs":         "kel-soft-rotation",
		"kel-history-log-identical-copies": "kel-soft-rotation",
		"kel-history-log-copy-encoding":    "kel-soft-rotation",
		"kel-history-log-unusable-copy":    "kel-baseline",
		"kel-history-log-adoption-forked":  "witness-adoption-forked",
	} {
		a, _ := json.Marshal(agr[name].exp)
		b, _ := json.Marshal(agr[inline].exp)
		if !bytes.Equal(a, b) || agr[name].at != agr[inline].at {
			t.Errorf("%s: other result than %s", name, inline)
		}
	}
	// The same bundle, with and without the verification time or the
	// history that the description names.
	for a, b := range map[string]string{
		"kel-history-log-joint-authority":             "kel-history-log-at-independent",
		"kel-history-snapshot-revoked-widens":         "kel-history-snapshot-at-independent",
		"kel-history-snapshot-revoked-widens-without": "kel-history-snapshot-revoked-widens",
	} {
		if !bytes.Equal(agr[a].bundle, agr[b].bundle) {
			t.Errorf("%s and %s have different bundles", a, b)
		}
	}
}

// snapshotAgreementChecklist maps each agreement/ item of the README
// "Required coverage for M6 key snapshots" list to its outcome: the verdict
// and error code, or "usage".
var snapshotAgreementChecklist = map[string]string{
	// Supplied key event logs.
	"kel-history-log-equals-inline":    "VALID",
	"kel-history-log-two-logs":         "VALID",
	"kel-history-log-identical-copies": "VALID",
	"kel-history-log-copy-encoding":    "VALID",
	"kel-history-log-own-duplicate":    "INVALID E_DUPLICATE_KEY_EVENT",
	"kel-history-log-own-copy-signers": "INVALID E_KEL_AUTHORITY",
	"kel-history-log-declaration":      "INDETERMINATE E_KEY_COMPROMISED",
	"kel-history-log-joint-authority":  "INVALID E_KEL_AUTHORITY",
	"kel-history-log-at-independent":   "INVALID E_KEL_AUTHORITY",
	"kel-history-log-own-copy-wins":    "INDETERMINATE E_UNSUPPORTED_ALG",
	"kel-history-log-unusable-copy":    "VALID",
	"kel-history-log-unsupported-alg":  "INDETERMINATE E_UNSUPPORTED_ALG",
	"kel-history-log-reserved-note":    "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	"kel-history-log-gap-filled":       "VALID",
	"kel-history-log-dangling":         "INDETERMINATE E_KEL_MISSING",
	"kel-history-log-fork-evidence":    "INDETERMINATE E_KEL_DUPLICITY",
	"kel-history-log-fork-alone":       "VALID",
	"kel-history-log-768-events":       "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	// Supplied key snapshots.
	"kel-history-snapshot-only":                         "VALID",
	"kel-history-snapshot-tail":                         "VALID",
	"kel-history-snapshot-superseded":                   "VALID",
	"kel-history-snapshot-and-log":                      "VALID",
	"kel-history-snapshot-covered":                      "VALID",
	"kel-history-snapshot-unusable-copy":                "INDETERMINATE E_UNSUPPORTED_ALG",
	"kel-history-snapshot-floor":                        "INDETERMINATE E_KEY_COMPROMISED",
	"kel-history-snapshot-reach-back":                   "INDETERMINATE E_KEY_COMPROMISED",
	"kel-history-snapshot-fork-below-anchor":            "INDETERMINATE E_KEL_DUPLICITY",
	"kel-history-snapshot-fork-below-anchor-early-key":  "VALID",
	"kel-history-snapshot-forged-rotation":              "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-forged-rotation-inline":       "INVALID E_KEL_AUTHORITY",
	"kel-history-snapshot-forged-rotation-covered":      "INVALID E_KEL_AUTHORITY",
	"kel-history-snapshot-promotion":                    "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-key":                       "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-compromised":               "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-loop":                      "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-nonce":                     "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-prev":                      "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-dangling":                  "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-other-identity":            "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-names-rotation":               "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-false-record-joint-authority": "INVALID E_KEL_AUTHORITY",
	"kel-history-snapshot-forged-trusted":               "VALID",
	"kel-history-snapshot-seal-presented":               "VALID",
	"kel-history-snapshot-seal-missing":                 "INDETERMINATE E_KEY_COMPROMISED",
	"kel-history-snapshot-revoked-widens":               "INVALID E_REVOKED",
	"kel-history-snapshot-at-independent":               "INVALID E_REVOKED",
	"kel-history-snapshot-revoked-widens-without":       "INDETERMINATE E_KEY_UNKNOWN",
	"kel-history-snapshot-seal-narrows":                 "VALID",
	"kel-history-snapshot-seal-narrows-presented":       "INVALID E_REVOKED",
	"kel-history-snapshot-party-key":                    "INDETERMINATE E_PARTY_KEY",
	"kel-history-snapshot-unjudged":                     "VALID",
	"kel-history-snapshot-two":                          "VALID",
	"kel-history-snapshot-conflict-both-identities":     "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-conflict-delegation":          "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-conflict-status":              "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-conflict-status-in-chain":     "VALID",
	"kel-history-snapshot-conflict-party-key":           "INDETERMINATE E_PARTY_KEY",
	"kel-history-snapshot-conflict-then-invalid":        "INVALID E_KEL",
	"kel-history-snapshot-k9-threshold":                 "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-k9-revealed-op-key":           "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-k9-declared-key":              "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-k9-witness":                   "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-threshold":                 "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-limits":                                "VALID",
	"kel-history-halted":                                "INDETERMINATE E_UNSUPPORTED_SPEC",
	// Never read from a bundle.
	"kel-key-snapshot-element": "INVALID E_SCHEMA",
	"kel-key-snapshots-member": "INVALID E_SCHEMA",
	// Witnessed identities.
	"kel-history-snapshot-witnessed":               "VALID",
	"kel-history-snapshot-witnessed-stale":         "INDETERMINATE E_KEY_STATE_STALE",
	"kel-history-snapshot-checkpoint-names-record": "VALID",
	"kel-history-snapshot-kc-witnesses":            "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-witnesses-absent":     "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-log-checkpoint-head":              "VALID",
	"kel-history-log-checkpoint-head-without":      "INDETERMINATE E_KEY_STATE_CONFLICT",
	"kel-history-log-newer-tip":                    "VALID",
	"kel-history-log-newer-tip-other-witnesses":    "INDETERMINATE E_KEY_STATE_STALE",
	"kel-history-log-newer-tip-plain":              "VALID",
	"kel-history-log-adopts-witnesses":             "INDETERMINATE E_KEY_STATE_STALE",
	"kel-history-snapshot-kc-witnesses-max-age":    "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-witnesses-keys":       "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-snapshot-kc-witnesses-added":      "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-log-adoption-forked":              "VALID",
	"kel-history-snapshot-adoption-forked":         "VALID",
	"kel-history-log-adoption-forked-declared":     "INDETERMINATE E_KEY_COMPROMISED",
	// Usage errors (H1–H6).
	"history-usage-17-logs":                    "usage",
	"history-usage-17-snapshots":               "usage",
	"history-usage-not-a-log":                  "usage",
	"history-usage-snapshot-as-log":            "usage",
	"history-usage-log-duplicate-member":       "usage",
	"history-usage-log-257-elements":           "usage",
	"history-usage-snapshot-malformed":         "usage",
	"history-usage-two-snapshots-one-identity": "usage",
	"history-usage-event-in-two-snapshots":     "usage",
	"history-usage-log-schema":                 "usage",
	"history-usage-log-signature":              "usage",
	"history-usage-log-key-rejected":           "usage",
	"history-usage-copies-differ":              "usage",
	"history-usage-769-events":                 "usage",
	"history-usage-log-invalid":                "usage",
	"history-usage-joint-material":             "usage",
	"history-usage-snapshot-log-conflict":      "usage",
	"history-usage-snapshot-log-kc":            "usage",
	"history-usage-invalid-bundle":             "usage",
}

// snapshotNegChecklist maps each negotiation/ item of the README "Required
// coverage for M6 key snapshots" list to its outcome.
var snapshotNegChecklist = map[string]string{
	"kel-history-log-embedded":                       "VALID",
	"kel-history-snapshot-embedded":                  "VALID",
	"kel-history-outer-events-still-excluded":        "VALID",
	"kel-history-outer-events-excluded-with-history": "VALID",
	"kel-history-log-embedded-declaration":           "VALID",
	"kel-history-snapshot-v9-conflict":               "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-log-joint-invalid":                  "INVALID E_KEL_AUTHORITY",
	"kel-history-log-each-run":                       "INDETERMINATE E_KEL_MISSING",
	"history-usage-negotiation":                      "usage",
}

// snapshotRequestChecklist maps each request/ item of the README "Required
// coverage for M6 key snapshots" list to its outcome.
var snapshotRequestChecklist = map[string]string{
	"kel-history-owner-log":                      "VALID",
	"kel-history-owner-missing":                  "INDETERMINATE E_KEL_MISSING",
	"kel-history-owner-snapshot-tail":            "VALID",
	"kel-history-owner-conflict":                 "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-status-conflict":                "INDETERMINATE E_KEY_SNAPSHOT_CONFLICT",
	"kel-history-owner-floor":                    "INDETERMINATE E_KEY_COMPROMISED",
	"kel-history-bound-snapshot":                 "VALID",
	"kel-history-bound-request-events-excluded":  "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"kel-history-bound-joint-invalid":            "INVALID E_AGREEMENT",
	"kel-history-bound-witnessed":                "VALID",
	"kel-history-bound-witnessed-embedded-stale": "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"kel-history-bound-snapshots-embedded-only":  "VALID",
	"kel-history-bound-snapshots-request-only":   "VALID",
	"kel-history-bound-snapshots-each-own":       "VALID",
	"kel-history-bound-snapshots-shared":         "VALID",
	"kel-history-bound-snapshots-neither":        "VALID",
	"history-usage-request":                      "usage",
}

// snapshotsChecklist maps each snapshots/ item of the README "Required
// coverage for M6 key snapshots" list to its outcome: the verdict and error
// code of CheckKeySnapshot, or "made" or the error code of
// SnapshotKeyEvents.
var snapshotsChecklist = map[string]string{
	// CheckKeySnapshot (RFC-0002 §8.1).
	"inception-only":                       "VALID",
	"life-cycle-terminal":                  "VALID",
	"witnessed-chain":                      "VALID",
	"noncanonical-encoding":                "VALID",
	"duplicate-member":                     "INVALID E_DUPLICATE_KEY",
	"schema-type-reserved-name":            "INVALID E_SCHEMA",
	"schema-identity-did-key":              "INVALID E_SCHEMA",
	"schema-spec-member":                   "INVALID E_SCHEMA",
	"schema-records-empty":                 "INVALID E_SCHEMA",
	"schema-record-seals":                  "INVALID E_SCHEMA",
	"schema-record-sequence":               "INVALID E_SCHEMA",
	"schema-record-without-nonce":          "INVALID E_SCHEMA",
	"schema-record-0-terminal":             "INVALID E_SCHEMA",
	"schema-record-0-compromised":          "INVALID E_SCHEMA",
	"schema-terminal-not-last":             "INVALID E_SCHEMA",
	"schema-key-without-next":              "INVALID E_SCHEMA",
	"schema-next-without-key":              "INVALID E_SCHEMA",
	"schema-event-uppercase":               "INVALID E_SCHEMA",
	"schema-nonce-15-bytes":                "INVALID E_SCHEMA",
	"schema-nonce-65-bytes":                "INVALID E_SCHEMA",
	"schema-digests-unsorted":              "INVALID E_SCHEMA",
	"schema-threshold-over-digests":        "INVALID E_SCHEMA",
	"schema-compromised-empty":             "INVALID E_SCHEMA",
	"schema-compromised-unsorted":          "INVALID E_SCHEMA",
	"schema-compromised-17":                "INVALID E_SCHEMA",
	"schema-witnesses-null":                "INVALID E_SCHEMA",
	"schema-witnesses-threshold-0":         "INVALID E_SCHEMA",
	"schema-witnesses-threshold-over-keys": "INVALID E_SCHEMA",
	"schema-witnesses-unsorted":            "INVALID E_SCHEMA",
	"schema-witnesses-9-keys":              "INVALID E_SCHEMA",
	"schema-witnesses-max-age-59":          "INVALID E_SCHEMA",
	"schema-witnesses-max-age-over":        "INVALID E_SCHEMA",
	"schema-records-1025":                  "INVALID E_SCHEMA",
	"records-1024":                         "VALID",
	"key-rejected":                         "INVALID E_KEY",
	"key-compromised-rejected":             "INVALID E_KEY",
	"key-witness-rejected":                 "INVALID E_KEY",
	"binding-mismatch":                     "INVALID E_KEY_SNAPSHOT",
	"duplicate-event":                      "INVALID E_KEY_SNAPSHOT",
	"order-schema-before-key":              "INVALID E_SCHEMA",
	"order-key-before-binding":             "INVALID E_KEY",
	// SnapshotKeyEvents (RFC-0002 §8.2).
	"snapshot-tip":                    "made",
	"snapshot-log-order":              "made",
	"snapshot-anchor-middle":          "made",
	"snapshot-rolling-overlap":        "made",
	"snapshot-rolling-adjacent":       "made",
	"snapshot-older-log-keeps-base":   "made",
	"snapshot-empty-log-keeps-base":   "made",
	"snapshot-anchor-below-base":      "made",
	"snapshot-other-identity-gap":     "made",
	"snapshot-witnessed-log":          "made",
	"snapshot-witnessed-rolling":      "made",
	"snapshot-base-other-identity":    "E_KEY_SNAPSHOT",
	"snapshot-base-malformed":         "E_KEY_SNAPSHOT",
	"snapshot-log-not-json":           "E_JSON",
	"snapshot-not-a-log":              "E_SCHEMA",
	"snapshot-invalid-log":            "E_KEL_AUTHORITY",
	"snapshot-invalid-other-identity": "E_KEL_AUTHORITY",
	"snapshot-duplicate-event":        "E_DUPLICATE_KEY_EVENT",
	"snapshot-reserved-element":       "E_UNSUPPORTED_KEY_EVENT",
	"snapshot-unsupported-alg":        "E_UNSUPPORTED_ALG",
	"snapshot-marks-order":            "E_UNSUPPORTED_KEY_EVENT",
	"snapshot-no-inception":           "E_KEL_MISSING",
	"snapshot-gap":                    "E_KEL_MISSING",
	"snapshot-fork":                   "E_KEL_DUPLICITY",
	"snapshot-fork-with-base":         "E_KEL_DUPLICITY",
	"snapshot-forged-base":            "E_KEY_SNAPSHOT_CONFLICT",
	"snapshot-forged-base-covered":    "E_KEY_SNAPSHOT_CONFLICT",
	"snapshot-anchor-unknown":         "E_KEL_MISSING",
	"snapshot-anchor-other-identity":  "E_KEL_MISSING",
	"snapshot-limit-1025":             "E_KEY_SNAPSHOT_LIMIT",
	"snapshot-limit-1024":             "made",
	"snapshot-base-names-rotation":    "E_KEL_MISSING",
	"snapshot-gap-before-fork":        "E_KEL_MISSING",
	"snapshot-size-1048576":           "made",
	"snapshot-size-1048577":           "E_KEY_SNAPSHOT_LIMIT",
	// The order of N1 to N5, and what they do not read.
	"snapshot-reserved-element-no-inception": "E_UNSUPPORTED_KEY_EVENT",
	"snapshot-other-identity-fork":           "made",
	"snapshot-limit-anchor-below":            "made",
	"snapshot-limit-anchor-unknown":          "E_KEL_MISSING",
}

// TestCheckSnapshotVectorsDetectsMismatch makes sure the generator's guard
// fails on a wrong expectation for a snapshots/ vector and for a usage
// error.
func TestCheckSnapshotVectorsDetectsMismatch(t *testing.T) {
	g := newGen()
	byName := map[string]snapVector{}
	for _, v := range g.snapshotVectors() {
		byName[v.name] = v
	}
	check, tip := byName["inception-only"], byName["snapshot-tip"]
	if err := checkSnapshotVectors([]snapVector{check, tip}); err != nil {
		t.Fatalf("correct expectations rejected: %v", err)
	}
	check.check.SnapshotID = ptr("sha256:" + strings.Repeat("0", 64))
	if err := checkSnapshotVectors([]snapVector{check}); err == nil || !strings.Contains(err.Error(), "snapshots inception-only") {
		t.Errorf("a wrong snapshot_id is not detected: %v", err)
	}
	tip.out = append([]byte(" "), tip.out...)
	if err := checkSnapshotVectors([]snapVector{tip}); err == nil || !strings.Contains(err.Error(), "other bytes") {
		t.Errorf("other bytes are not detected: %v", err)
	}
	for _, v := range g.agreementVectors() {
		switch v.name {
		case "history-usage-17-logs":
			v.usageError = false
		case "kel-history-log-equals-inline":
			v.usageError = true
		default:
			continue
		}
		if err := checkAgainstVerifier([]agrVector{v}, nil, nil); err == nil || !strings.Contains(err.Error(), "agreement "+v.name) {
			t.Errorf("%s: a wrong usage error is not detected: %v", v.name, err)
		}
	}
}
