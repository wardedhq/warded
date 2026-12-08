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

const vectors = "../../../testvectors"

func runCLI(t *testing.T, stdin []byte, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, bytes.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestVerifyVectors(t *testing.T) {
	var index struct{ Agreement []string }
	raw, err := os.ReadFile(filepath.Join(vectors, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	exits := map[string]int{"VALID": 0, "INVALID": 1, "INDETERMINATE": 2}
	for _, p := range index.Agreement {
		dir := filepath.Join(vectors, p)
		var d struct {
			VerificationTime string          `json:"verification_time"`
			Expected         json.RawMessage `json:"expected"`
		}
		db, _ := os.ReadFile(filepath.Join(dir, "vector.json"))
		if err := json.Unmarshal(db, &d); err != nil {
			t.Fatal(err)
		}
		var exp struct{ Verdict string }
		json.Unmarshal(d.Expected, &exp)
		code, out, _ := runCLI(t, nil, "verify", "--at", d.VerificationTime, filepath.Join(dir, "bundle.json"))
		if code != exits[exp.Verdict] {
			t.Errorf("%s: exit %d, want %d", p, code, exits[exp.Verdict])
		}
		var compact bytes.Buffer
		json.Compact(&compact, d.Expected)
		if out != compact.String()+"\n" {
			t.Errorf("%s: output\n%s\nwant\n%s", p, out, compact.String())
		}
	}
}

func TestVerifyStdinAndUsage(t *testing.T) {
	code, out, _ := runCLI(t, []byte(`{"spec":"warded/0.3"}`), "verify", "--at", "2026-12-08T12:00:00Z", "-")
	if code != 2 || !strings.HasPrefix(out, `{"verdict":"INDETERMINATE","error":"E_UNSUPPORTED_SPEC"`) {
		t.Fatalf("stdin: %d %s", code, out)
	}
	for _, args := range [][]string{
		nil,
		{"frobnicate"},
		{"verify"},
		{"verify", "-"},
		{"verify", "--at", "2026-12-08T12:00:00", "-"},
		{"verify", "--at", "2026-12-08T12:00:00Z"},
		{"verify", "--at", "2026-12-08T12:00:00Z", "a", "b"},
		{"verify", "--bogus", "-"},
		{"verify", "--at", "2026-12-08T12:00:00Z", filepath.Join(t.TempDir(), "missing.json")},
		{"canonicalize"},
		{"canonicalize", "a", "b"},
		{"canonicalize", filepath.Join(t.TempDir(), "missing.json")},
	} {
		if code, out, _ := runCLI(t, nil, args...); code != 64 || out != "" {
			t.Errorf("%v: exit %d, stdout %q", args, code, out)
		}
	}
}

func TestCanonicalize(t *testing.T) {
	code, out, _ := runCLI(t, []byte(" {\"b\":1, \"a\":[true]} \n"), "canonicalize", "-")
	if code != 0 || out != `{"a":[true],"b":1}` {
		t.Fatalf("got %d %q", code, out)
	}
	code, out, _ = runCLI(t, []byte(`[1.0]`), "canonicalize", "-")
	if code != 1 || out != "{\"error\":\"E_NUMBER\"}\n" {
		t.Fatalf("got %d %q", code, out)
	}
	f := filepath.Join(t.TempDir(), "in.json")
	os.WriteFile(f, bytes.Repeat([]byte(" "), 1<<20+10), 0o644)
	if code, out, _ = runCLI(t, nil, "canonicalize", f); code != 1 || out != "{\"error\":\"E_SIZE\"}\n" {
		t.Fatalf("oversize: %d %q", code, out)
	}
}

// TestVerifyArgGrammar pins the argument grammar shared with the TypeScript
// CLI (interop/conformance.mjs checks both tools agree on these cases).
func TestVerifyArgGrammar(t *testing.T) {
	f := vectors + "/agreement/001-valid-two-party/bundle.json"
	const at = "2026-12-08T12:00:00Z"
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
		{[]string{"--at", "2026-12-08T12:00:00+01:00", f}, exitUsage},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		if got := run(append([]string{"verify"}, c.args...), strings.NewReader(""), &out, &errb); got != c.want {
			t.Errorf("verify %q: exit %d, want %d (stderr %q)", c.args, got, c.want, errb.String())
		}
	}
}
