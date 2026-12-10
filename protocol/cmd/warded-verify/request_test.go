// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyRequestVectors(t *testing.T) {
	if n := runVectorDir(t, "request", "verify-request", "request-bundle.json"); n == 0 {
		t.Fatal("no request vectors")
	}
}

// testKey returns the did:key of a test identity, from keys.json.
func testKey(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectors, "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]string
	if err := json.Unmarshal(raw, &keys); err != nil || keys[name] == "" {
		t.Fatalf("keys.json: no %s (%v)", name, err)
	}
	return keys[name]
}

// TestVerifyRequestArgGrammar pins the argument grammar of verify-request:
// that of verify (TestVerifyArgGrammar), with --owner and --server, each
// at most once, in any position, whose values are actor identifiers.
func TestVerifyRequestArgGrammar(t *testing.T) {
	f := vectorFile(t, "request", "valid-send", "request-bundle.json")
	const at = "2026-12-10T09:03:00Z"
	alice, bob, g, h := testKey(t, "alice"), testKey(t, "bob"), testKey(t, "server-g"), testKey(t, "server-h")
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"--at", at, f}, 0},
		{[]string{"--at=" + at, f}, 0},
		{[]string{f, "--at", at}, 0},
		{[]string{"-at", at, f}, exitUsage},
		{[]string{"--at", at, "--", f}, exitUsage},
		{[]string{"--at", at, "--at", at, f}, exitUsage},
		{[]string{"--at", at}, exitUsage},
		{[]string{"--at", at, f, f}, exitUsage},
		{[]string{f}, exitUsage},
		{[]string{"--at"}, exitUsage},
		{[]string{"--at=", f}, exitUsage},
		{[]string{"--at", "2026-12-10T09:03:00+01:00", f}, exitUsage},
		// --owner and --server.
		{[]string{"--at", at, "--owner", alice, f}, 0},
		{[]string{"--at", at, "--owner=" + alice, "--server=" + g, f}, 0},
		{[]string{"--owner", alice, f, "--server", g, "--at", at}, 0},
		{[]string{"--at", at, "--owner", "did:warded:" + strings.Repeat("ab", 32), f}, exitMismatch},
		{[]string{"--at", at, "--owner", bob, f}, exitMismatch},
		{[]string{"--at", at, "--server", h, f}, exitMismatch},
		{[]string{"--at", at, "--owner", alice, "--server", h, f}, exitMismatch},
		{[]string{"--at", at, "--owner", alice, "--owner", alice, f}, exitUsage},
		{[]string{"--at", at, "--server", g, "--server=" + g, f}, exitUsage},
		{[]string{"--at", at, "--owner", f}, exitUsage},
		{[]string{"--at", at, "--owner=", f}, exitUsage},
		{[]string{"--at", at, "--owner", "alice", f}, exitUsage},
		{[]string{"--at", at, "--server", "did:key:z6Mk", f}, exitUsage},
		{[]string{"--at", at, "--owner", "did:warded:AB", f}, exitUsage},
		{[]string{"--at", at, "-owner", alice, f}, exitUsage},
		{[]string{"--at", at, "--agent", alice, f}, exitUsage},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		if got := run(append([]string{"verify-request"}, c.args...), strings.NewReader(""), &out, &errb); got != c.want {
			t.Errorf("verify-request %q: exit %d, want %d (stderr %q)", c.args, got, c.want, errb.String())
		}
	}
	// verify and verify-negotiation take no --owner or --server.
	for _, cmd := range []string{"verify", "verify-negotiation"} {
		if code, _, _ := runCLI(t, nil, cmd, "--at", at, "--owner", alice, f); code != exitUsage {
			t.Errorf("%s --owner: exit %d", cmd, code)
		}
	}
	// Both values invalid: the first is reported, --owner before --server,
	// whatever their order on the command line.
	for _, args := range [][]string{
		{"--at", at, "--owner", "bad1", "--server", "bad2", f},
		{"--server", "bad2", "--owner", "bad1", "--at", at, f},
	} {
		code, out, errOut := runCLI(t, nil, append([]string{"verify-request"}, args...)...)
		if code != exitUsage || out != "" || !strings.Contains(errOut, `--owner "bad1" is not an actor identifier`) || strings.Contains(errOut, "bad2") {
			t.Errorf("verify-request %q: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

// TestVerifyRequestOwnerServer checks the comparison of RFC-0007 §11.9:
// outside VerifyRequest, it never changes the printed result; a VALID
// result naming another owner or server exits 3; any other verdict keeps
// its exit code; stderr says, for each of owner and server, whether it
// matches, mismatches or was not compared.
func TestVerifyRequestOwnerServer(t *testing.T) {
	alice, mallory, g := testKey(t, "alice"), testKey(t, "mallory"), testKey(t, "server-g")
	at := func(name string) string {
		raw, err := os.ReadFile(strings.TrimSuffix(vectorFile(t, "request", name, "request-bundle.json"), "request-bundle.json") + "vector.json")
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			VerificationTime string `json:"verification_time"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		return d.VerificationTime
	}
	cases := []struct {
		vector string
		opts   []string
		want   int
		stderr []string
	}{
		// owner-mallory is VALID with owner mallory: pinned to alice, it
		// is refused.
		{"owner-mallory", nil, 0, []string{"owner: not compared with any expected owner", "server: not compared with any expected server"}},
		{"owner-mallory", []string{"--owner", alice}, exitMismatch, []string{"owner: MISMATCH: the result names " + mallory + ", expected " + alice}},
		{"owner-mallory", []string{"--owner", mallory, "--server", g}, 0, []string{"owner: matches the expected owner", "server: matches the expected server"}},
		// INVALID: nothing to compare, exit 1.
		{"scope-server-h", []string{"--owner", alice, "--server", g}, 1, []string{"owner: not compared (the result names no owner)", "server: not compared (the result names no server)"}},
		// INDETERMINATE with an owner: a mismatch is reported, the exit
		// code stays 2.
		{"time-leaf-stale", []string{"--owner", mallory}, 2, []string{"owner: MISMATCH"}},
		// INDETERMINATE with an unresolved chain: no owner, a server.
		{"chain-leaf-absent", []string{"--owner", alice, "--server", g}, 2, []string{"owner: not compared (the result names no owner)", "server: matches the expected server"}},
	}
	for _, c := range cases {
		f := vectorFile(t, "request", c.vector, "request-bundle.json")
		args := append([]string{"verify-request", "--at", at(c.vector)}, c.opts...)
		code, out, errOut := runCLI(t, nil, append(args, f)...)
		_, plain, _ := runCLI(t, nil, "verify-request", "--at", at(c.vector), f)
		if code != c.want || out != plain {
			t.Errorf("%s %q: exit %d, want %d; stdout changed: %v", c.vector, c.opts, code, c.want, out != plain)
		}
		for _, s := range c.stderr {
			if !strings.Contains(errOut, s) {
				t.Errorf("%s %q: stderr %q lacks %q", c.vector, c.opts, errOut, s)
			}
		}
	}
}

// TestKeysMergeRequest checks keys merge into a request bundle: the merged
// key events also go into its embedded agreement bundle when it names
// their identity (RFC-0007 §5.1: the key events of a request bundle never
// apply to its agreement).
func TestKeysMergeRequest(t *testing.T) {
	f := vectorFile(t, "request", "warded-bound-counterparty-key-events", "request-bundle.json")
	const at = "2026-12-10T09:03:00Z"
	type result struct {
		Verdict   string `json:"verdict"`
		Agreement *struct {
			Verdict string  `json:"verdict"`
			Error   *string `json:"error"`
			Window  *string `json:"window"`
		} `json:"agreement"`
	}
	verify := func(stdin []byte, file string) (int, result) {
		code, out, _ := runCLI(t, stdin, "verify-request", "--at", at, file)
		var r result
		if err := json.Unmarshal([]byte(out), &r); err != nil || r.Agreement == nil {
			t.Fatalf("result %s", out)
		}
		return code, r
	}
	if code, r := verify(nil, f); code != 2 || r.Agreement.Verdict != "INDETERMINATE" || r.Agreement.Error == nil || *r.Agreement.Error != "E_KEL_MISSING" {
		t.Fatalf("before: exit %d, %+v", code, r.Agreement)
	}
	// Merged with an empty log: the request bundle's own key events (the
	// inception of bob-w, the counterparty) go into the embedded bundle,
	// which names bob-w as a participant.
	code, merged, errOut := runCLI(t, []byte(`{"type":"warded.key-event-log","key_events":[]}`), "keys", "merge", f, "-")
	if code != 0 {
		t.Fatalf("merge: %d %s %s", code, merged, errOut)
	}
	code, r := verify([]byte(merged), "-")
	if code != 0 || r.Verdict != "VALID" || r.Agreement.Verdict != "VALID" || r.Agreement.Window == nil || *r.Agreement.Window != "WITHIN_VALIDITY" {
		t.Fatalf("after: exit %d, %s %+v", code, r.Verdict, r.Agreement)
	}
	var mb struct {
		KeyEvents []json.RawMessage `json:"key_events"`
		Agreement struct {
			KeyEvents []json.RawMessage `json:"key_events"`
		} `json:"agreement"`
	}
	if err := json.Unmarshal([]byte(merged), &mb); err != nil || len(mb.KeyEvents) != 1 || len(mb.Agreement.KeyEvents) != 1 ||
		!bytes.Equal(mb.KeyEvents[0], mb.Agreement.KeyEvents[0]) {
		t.Fatalf("merged bundle: %s", merged)
	}
	// A request bundle without an agreement gains key events at the top
	// level only; an agreement that names no identity of the merged list
	// is left unchanged.
	bob := vectorFile(t, "keys", "inception-alone", "key-event-log.json")
	for _, name := range []string{"valid-send", "bound-valid"} {
		src := vectorFile(t, "request", name, "request-bundle.json")
		raw, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		code, out, _ := runCLI(t, nil, "keys", "merge", src, bob)
		var before, after struct {
			Agreement json.RawMessage   `json:"agreement"`
			KeyEvents []json.RawMessage `json:"key_events"`
		}
		_, canon, _ := runCLI(t, raw, "canonicalize", "-")
		if code != 0 || json.Unmarshal([]byte(canon), &before) != nil || json.Unmarshal([]byte(out), &after) != nil ||
			!bytes.Equal(before.Agreement, after.Agreement) || len(after.KeyEvents) != 1 {
			t.Errorf("%s: merge %d %s", name, code, out)
		}
	}
	// An agreement member whose key_events is not an array is rejected.
	tmp := filepath.Join(t.TempDir(), "rb.json")
	doc := `{"type":"warded.request-bundle","key_events":[],"agreement":{"agreement":{"participants":[{"actor":"` + aliceW(t) + `"}]},"key_events":{}}}`
	if err := os.WriteFile(tmp, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	fixed := vectorFile(t, "keys", "fixed-identity", "key-event-log.json")
	if code, out, _ := runCLI(t, nil, "keys", "merge", tmp, fixed); code != 1 || out != "{\"error\":\"E_SCHEMA\"}\n" {
		t.Errorf("agreement key_events not an array: exit %d, stdout %q", code, out)
	}
}
