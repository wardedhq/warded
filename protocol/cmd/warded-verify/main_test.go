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

// runVectorDir runs one CLI subcommand over every vector of an index
// category and checks the exit code and the exact output line.
func runVectorDir(t *testing.T, category, cmd, file string) int {
	t.Helper()
	var index map[string]json.RawMessage
	raw, err := os.ReadFile(filepath.Join(vectors, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	var paths []string
	if err := json.Unmarshal(index[category], &paths); err != nil {
		t.Fatal(err)
	}
	exits := map[string]int{"VALID": 0, "INVALID": 1, "INDETERMINATE": 2}
	for _, p := range paths {
		dir := filepath.Join(vectors, p)
		var d struct {
			VerificationTime string          `json:"verification_time"`
			Expected         json.RawMessage `json:"expected"`
		}
		db, err := os.ReadFile(filepath.Join(dir, "vector.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(db, &d); err != nil {
			t.Fatal(err)
		}
		var exp struct{ Verdict string }
		if err := json.Unmarshal(d.Expected, &exp); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runCLI(t, nil, cmd, "--at", d.VerificationTime, filepath.Join(dir, file))
		if want, ok := exits[exp.Verdict]; !ok || code != want {
			t.Errorf("%s: exit %d, verdict %q", p, code, exp.Verdict)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, d.Expected); err != nil {
			t.Fatal(err)
		}
		if out != compact.String()+"\n" {
			t.Errorf("%s: output\n%s\nwant\n%s", p, out, compact.String())
		}
	}
	return len(paths)
}

func TestVerifyVectors(t *testing.T) {
	if n := runVectorDir(t, "agreement", "verify", "bundle.json"); n == 0 {
		t.Fatal("no agreement vectors")
	}
}

func TestVerifyNegotiationVectors(t *testing.T) {
	if n := runVectorDir(t, "negotiation", "verify-negotiation", "negotiation.json"); n == 0 {
		t.Fatal("no negotiation vectors")
	}
}

func TestVerifyNegotiationStdinAndUsage(t *testing.T) {
	const at = "2026-12-08T12:00:00Z"
	code, out, _ := runCLI(t, []byte(`{"spec":"warded/0.3"}`), "verify-negotiation", "--at", at, "-")
	if code != 2 || !strings.HasPrefix(out, `{"verdict":"INDETERMINATE","error":"E_UNSUPPORTED_SPEC"`) {
		t.Fatalf("stdin: %d %s", code, out)
	}
	code, out, _ = runCLI(t, []byte(`[1.0]`), "verify-negotiation", "--at", at, "-")
	if code != 1 || !strings.HasPrefix(out, `{"verdict":"INVALID","error":"E_NUMBER"`) {
		t.Fatalf("number: %d %s", code, out)
	}
	// A plain agreement bundle is not a negotiation bundle, and vice versa.
	agr := filepath.Join(vectors, "agreement/001-valid-two-party/bundle.json")
	if code, out, _ = runCLI(t, nil, "verify-negotiation", "--at", at, agr); code != 1 || !strings.Contains(out, `"error":"E_SCHEMA"`) {
		t.Fatalf("agreement bundle as negotiation: %d %s", code, out)
	}
	neg := filepath.Join(vectors, "negotiation/001-mvp-resolved-self-signed/negotiation.json")
	if code, out, _ = runCLI(t, nil, "verify", "--at", at, neg); code != 1 || !strings.Contains(out, `"error":"E_SCHEMA"`) {
		t.Fatalf("negotiation bundle as agreement: %d %s", code, out)
	}
	for _, args := range [][]string{
		{"verify-negotiation"},
		{"verify-negotiation", "-"},
		{"verify-negotiation", "--at", "2026-12-08T12:00:00", "-"},
		{"verify-negotiation", "--at", at},
		{"verify-negotiation", "--at", at, "a", "b"},
		{"verify-negotiation", "--bogus", "-"},
		{"verify-negotiation", "-at", at, "-"},
		{"verify-negotiation", "--at", at, "--at", at, "-"},
		{"verify-negotiation", "--at", at, filepath.Join(t.TempDir(), "missing.json")},
	} {
		if code, out, _ := runCLI(t, nil, args...); code != exitUsage || out != "" {
			t.Errorf("%v: exit %d, stdout %q", args, code, out)
		}
	}
}

func TestVerifyStdinAndUsage(t *testing.T) {
	// warded/0.4 (the previous version) and warded/0.6 are unsupported.
	for _, spec := range []string{"warded/0.4", "warded/0.6"} {
		code, out, _ := runCLI(t, []byte(`{"spec":"`+spec+`"}`), "verify", "--at", "2026-12-08T12:00:00Z", "-")
		if code != 2 || !strings.HasPrefix(out, `{"verdict":"INDETERMINATE","error":"E_UNSUPPORTED_SPEC"`) {
			t.Fatalf("stdin %s: %d %s", spec, code, out)
		}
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
	if err := os.WriteFile(f, bytes.Repeat([]byte(" "), 1<<20+10), 0o644); err != nil {
		t.Fatal(err)
	}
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
