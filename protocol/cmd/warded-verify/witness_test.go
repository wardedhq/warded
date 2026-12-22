// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
)

// stripCheckpoints writes a copy of the JSON object in src without its
// witness_checkpoints member (and, for a negotiation bundle, without that
// member in its embedded bundles) and returns its path and the removed
// outer member.
func stripCheckpoints(t *testing.T, src string) (string, canonical.Value) {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	v, err := canonical.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	cps, _ := v.Get("witness_checkpoints")
	v.Delete("witness_checkpoints")
	path := filepath.Join(t.TempDir(), "stripped.json")
	if err := os.WriteFile(path, canonical.Encode(v), 0o644); err != nil {
		t.Fatal(err)
	}
	return path, cps
}

// TestKeysMergeCheckpoints checks that keys merge merges witness
// checkpoints by checkpoint_id (RFC-0002 §5.11): into an RFC-0004 bundle
// and a request bundle, without duplicates, so that the merged bundle
// verifies as the original; into the embedded bundles of a negotiation
// bundle that judge their identity, never into the outer record; and that
// a witness_checkpoints member that is not an array is rejected.
func TestKeysMergeCheckpoints(t *testing.T) {
	type result struct {
		Verdict       string          `json:"verdict"`
		KeyRevocation string          `json:"key_revocation"`
		KeyFreshness  json.RawMessage `json:"key_freshness"`
	}
	expectedOf := func(src string) result {
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(src), "vector.json"))
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			Expected result `json:"expected"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		return d.Expected
	}
	count := func(doc, path string) int {
		v, err := canonical.Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		x, ok := v.Get(path)
		if !ok {
			return -1
		}
		return len(x.Elems)
	}

	// RFC-0004 and request bundles: the stripped bundle merged with the
	// original (its checkpoints twice, once from each input) verifies as
	// the original, with each checkpoint once.
	for _, c := range []struct{ category, name, file, cmd, at string }{
		{"agreement", "witness-fresh", "bundle.json", "verify", "2026-12-08T12:00:00Z"},
		{"request", "witness-owner", "request-bundle.json", "verify-request", "2026-12-10T09:03:00Z"},
	} {
		src := vectorFile(t, c.category, c.name, c.file)
		stripped, cps := stripCheckpoints(t, src)
		code, merged, errOut := runCLI(t, nil, "keys", "merge", stripped, src, src)
		if code != 0 {
			t.Fatalf("%s: merge %d %s %s", c.name, code, merged, errOut)
		}
		if n := count(merged, "witness_checkpoints"); n != len(cps.Elems) {
			t.Errorf("%s: %d checkpoints after merging, want %d", c.name, n, len(cps.Elems))
		}
		code, out, _ := runCLI(t, []byte(merged), c.cmd, "--at", c.at, "-")
		var got result
		if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 {
			t.Fatalf("%s: verify %d %s", c.name, code, out)
		}
		want := expectedOf(src)
		if got.Verdict != want.Verdict || got.KeyRevocation != want.KeyRevocation || canonicalOf(t, got.KeyFreshness) != canonicalOf(t, want.KeyFreshness) {
			t.Errorf("%s: merged result %s", c.name, out)
		}
		// Without checkpoints in any input, the member is not added.
		code, plain, _ := runCLI(t, nil, "keys", "merge", stripped, stripped)
		if code != 0 || count(plain, "witness_checkpoints") != -1 {
			t.Errorf("%s: member added without checkpoints: %s", c.name, plain)
		}
	}

	// A negotiation bundle: the checkpoints of witness-negotiation-fresh,
	// given in a separate object, go into the embedded bundle, which
	// names alice-x and bob-x, and never into the outer record; the
	// candidate then verifies as in witness-negotiation-fresh.
	stale := vectorFile(t, "negotiation", "witness-negotiation-stale", "negotiation.json")
	fresh := vectorFile(t, "negotiation", "witness-negotiation-fresh", "negotiation.json")
	raw, err := os.ReadFile(fresh)
	if err != nil {
		t.Fatal(err)
	}
	fv, err := canonical.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	ags, _ := fv.Get("agreements")
	cps, _ := ags.Elems[0].Get("witness_checkpoints")
	holder := filepath.Join(t.TempDir(), "checkpoints.json")
	if err := os.WriteFile(holder, canonical.Encode(canonical.Object(canonical.M("witness_checkpoints", cps))), 0o644); err != nil {
		t.Fatal(err)
	}
	code, merged, errOut := runCLI(t, nil, "keys", "merge", stale, holder)
	if code != 0 {
		t.Fatalf("negotiation merge: %d %s %s", code, merged, errOut)
	}
	if count(merged, "witness_checkpoints") != -1 {
		t.Error("negotiation merge: outer witness_checkpoints member")
	}
	mv, _ := canonical.Parse([]byte(merged))
	mags, _ := mv.Get("agreements")
	if got, _ := mags.Elems[0].Get("witness_checkpoints"); len(got.Elems) != len(cps.Elems) {
		t.Errorf("negotiation merge: embedded checkpoints %d, want %d", len(got.Elems), len(cps.Elems))
	}
	_, out, _ := runCLI(t, []byte(merged), "verify-negotiation", "--at", "2026-12-08T12:00:00Z", "-")
	_, want, _ := runCLI(t, nil, "verify-negotiation", "--at", "2026-12-08T12:00:00Z", fresh)
	if out != want {
		t.Errorf("negotiation merge: result\n%s\nwant\n%s", out, want)
	}

	// A witness_checkpoints member that is not an array is rejected.
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"witness_checkpoints":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	src := vectorFile(t, "agreement", "witness-fresh", "bundle.json")
	if code, out, _ := runCLI(t, nil, "keys", "merge", src, bad); code != 1 || out != "{\"error\":\"E_SCHEMA\"}\n" {
		t.Errorf("witness_checkpoints not an array: exit %d, stdout %q", code, out)
	}
}
