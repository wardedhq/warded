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

// indexPaths returns the vector directories of one index category.
func indexPaths(t *testing.T, category string) []string {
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
	return paths
}

// vectorDesc holds the descriptor members that the CLI needs.
type vectorDesc struct {
	VerificationTime string          `json:"verification_time"`
	Expected         json.RawMessage `json:"expected"`
	KeyHistory       struct {
		Logs      []string `json:"logs"`
		Snapshots []string `json:"snapshots"`
	} `json:"key_history"`
	ExpectedUsageError bool `json:"expected_usage_error"`
}

func readDesc(t *testing.T, dir string) vectorDesc {
	t.Helper()
	var d vectorDesc
	raw, err := os.ReadFile(filepath.Join(dir, "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// historyArgs returns the options that supply the key history of d, whose
// files are in dir.
func (d vectorDesc) historyArgs(dir string) []string {
	var args []string
	for _, f := range d.KeyHistory.Logs {
		args = append(args, "--key-events", filepath.Join(dir, f))
	}
	for _, f := range d.KeyHistory.Snapshots {
		args = append(args, "--key-snapshot", filepath.Join(dir, f))
	}
	return args
}

// runVectorDir runs one CLI subcommand over every vector of an index
// category, with the key history it supplies, and checks the exit code and
// the exact output line; a usage error prints nothing and exits 64. The
// keys command takes no --at (VerifyKeyEvents takes no verification time).
func runVectorDir(t *testing.T, category, cmd, file string) int {
	t.Helper()
	paths := indexPaths(t, category)
	exits := map[string]int{"VALID": 0, "INVALID": 1, "INDETERMINATE": 2}
	for _, p := range paths {
		dir := filepath.Join(vectors, p)
		d := readDesc(t, dir)
		args := append([]string{cmd, "--at", d.VerificationTime, filepath.Join(dir, file)}, d.historyArgs(dir)...)
		if cmd == "keys" {
			args = []string{cmd, filepath.Join(dir, file)}
		}
		code, out, errOut := runCLI(t, nil, args...)
		if d.ExpectedUsageError {
			if code != exitUsage || out != "" || !strings.Contains(errOut, "key history") {
				t.Errorf("%s: exit %d, stdout %q, stderr %q, want a usage error of the key history", p, code, out, errOut)
			}
			continue
		}
		var exp struct{ Verdict string }
		if err := json.Unmarshal(d.Expected, &exp); err != nil {
			t.Fatal(err)
		}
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

func TestKeysVectors(t *testing.T) {
	if n := runVectorDir(t, "keys", "keys", "key-event-log.json"); n == 0 {
		t.Fatal("no keys vectors")
	}
}

// vectorFile returns the path of file in the vector of category whose
// directory name ends with "-"+name.
func vectorFile(t *testing.T, category, name, file string) string {
	t.Helper()
	for _, p := range indexPaths(t, category) {
		if strings.HasSuffix(p, "-"+name) {
			return filepath.Join(vectors, p, file)
		}
	}
	t.Fatalf("no %s vector %s", category, name)
	return ""
}

func TestKeysStdinAndUsage(t *testing.T) {
	log, err := os.ReadFile(vectorFile(t, "keys", "inception-alone", "key-event-log.json"))
	if err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI(t, log, "keys", "-"); code != 0 || !strings.HasPrefix(out, `{"verdict":"VALID","error":null,"identities":[{"identity":"did:warded:`) {
		t.Fatalf("stdin: %d %s", code, out)
	}
	if code, out, _ := runCLI(t, []byte(`{"type":"warded.key-event-log","key_events":[1.0]}`), "keys", "-"); code != 1 ||
		out != "{\"verdict\":\"INVALID\",\"error\":\"E_NUMBER\",\"identities\":null}\n" {
		t.Fatalf("number: %d %q", code, out)
	}
	// A bundle is not a key event log.
	agr := filepath.Join(vectors, "agreement/001-valid-two-party/bundle.json")
	if code, out, _ := runCLI(t, nil, "keys", agr); code != 1 || out != "{\"verdict\":\"INVALID\",\"error\":\"E_SCHEMA\",\"identities\":null}\n" {
		t.Fatalf("bundle as log: %d %q", code, out)
	}
	f := vectorFile(t, "keys", "inception-alone", "key-event-log.json")
	for _, args := range [][]string{
		{"keys"},
		{"keys", f, f},
		{"keys", "--at", "2026-12-08T12:00:00Z", f},
		{"keys", "--at=2026-12-08T12:00:00Z", f},
		{"keys", "--bogus"},
		{"keys", filepath.Join(t.TempDir(), "missing.json")},
		{"keys", "merge"},
		{"keys", "merge", f},
		{"keys", "merge", "-", "-"},
		{"keys", "merge", "--bogus", f, f},
		{"keys", "merge", f, filepath.Join(t.TempDir(), "missing.json")},
	} {
		if code, out, _ := runCLI(t, log, args...); code != exitUsage || out != "" {
			t.Errorf("%v: exit %d, stdout %q", args, code, out)
		}
	}
}

func TestKeysMerge(t *testing.T) {
	alice := vectorFile(t, "keys", "fixed-identity", "key-event-log.json")
	bob := vectorFile(t, "keys", "inception-alone", "key-event-log.json")
	verifyKeys := func(doc string) (int, string) {
		code, out, _ := runCLI(t, []byte(doc), "keys", "-")
		return code, out
	}
	// Two logs: the merged log holds both inceptions, in argument order.
	code, out, _ := runCLI(t, nil, "keys", "merge", alice, bob)
	if code != 0 || strings.HasSuffix(out, "\n") {
		t.Fatalf("merge: %d %q", code, out)
	}
	if c, res := verifyKeys(out); c != 0 || strings.Count(res, `"identity":"did:warded:`) != 2 {
		t.Fatalf("merged log: %d %s", c, res)
	}
	// Merging a log with itself, from a file and from stdin, keeps one
	// copy of each event: the output is the canonical form of the log.
	ab, err := os.ReadFile(alice)
	if err != nil {
		t.Fatal(err)
	}
	_, canon, _ := runCLI(t, ab, "canonicalize", "-")
	if code, out, _ := runCLI(t, ab, "keys", "merge", alice, "-"); code != 0 || out != canon {
		t.Fatalf("self merge: %d %q", code, out)
	}
	// A relying party adds the key events of alice-w to a bundle that
	// omits them: INDETERMINATE E_KEL_MISSING before, VALID after, and the
	// result is the bundle of agreement/kel-baseline.
	bare := vectorFile(t, "agreement", "kel-no-key-events", "bundle.json")
	const at = "2026-12-08T12:00:00Z"
	if code, out, _ := runCLI(t, nil, "verify", "--at", at, bare); code != 2 || !strings.Contains(out, `"error":"E_KEL_MISSING"`) {
		t.Fatalf("bare bundle: %d %s", code, out)
	}
	code, merged, _ := runCLI(t, nil, "keys", "merge", bare, alice)
	if code != 0 {
		t.Fatalf("merge into bundle: %d %q", code, merged)
	}
	baseline, err := os.ReadFile(vectorFile(t, "agreement", "kel-baseline", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, want, _ := runCLI(t, baseline, "canonicalize", "-"); merged != want {
		t.Fatalf("merged bundle differs from kel-baseline:\n%s\n%s", merged, want)
	}
	if code, out, _ := runCLI(t, []byte(merged), "verify", "--at", at, "-"); code != 0 {
		t.Fatalf("merged bundle: %d %s", code, out)
	}
	// Rejected inputs: exit 1 and {"error": code}.
	tmp := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	long := vectorFile(t, "keys", "log-256-key-events", "key-event-log.json")
	for _, c := range []struct {
		files []string
		code  string
	}{
		{[]string{write("bad.json", `{"key_events":[`), alice}, "E_JSON"},
		{[]string{alice, write("dup.json", `{"a":1,"a":2}`)}, "E_DUPLICATE_KEY"},
		{[]string{write("array.json", `[]`), alice}, "E_SCHEMA"},
		{[]string{alice, write("notarray.json", `{"key_events":{}}`)}, "E_SCHEMA"},
		{[]string{long, bob}, "E_SCHEMA"},
	} {
		if code, out, _ := runCLI(t, nil, append([]string{"keys", "merge"}, c.files...)...); code != 1 || out != "{\"error\":\""+c.code+"\"}\n" {
			t.Errorf("%v: exit %d, stdout %q", c.files, code, out)
		}
	}
	// 256 events merged with a copy of themselves stay within the limit.
	if code, _, _ := runCLI(t, nil, "keys", "merge", long, long); code != 0 {
		t.Errorf("256 merged with themselves: exit %d", code)
	}
}

// TestKeysMergeNegotiation checks that keys merge also merges the merged
// outer key events, the first object's own included, into the embedded
// bundles of a negotiation bundle that name their identity (RFC-0002 §5.9,
// RFC-0005 §7.2): negotiation/kel-outer-declaration holds alice-w's
// declaration in its outer key_events only, so its candidate stays
// ACCEPTED; merging it with the same events from a log, or with any other
// input, makes the candidate PENDING, with the inner result of
// negotiation/kel-embedded-declaration.
func TestKeysMergeNegotiation(t *testing.T) {
	const at = "2026-12-08T12:00:00Z"
	neg := vectorFile(t, "negotiation", "kel-outer-declaration", "negotiation.json")
	raw, err := os.ReadFile(neg)
	if err != nil {
		t.Fatal(err)
	}
	var nb struct {
		KeyEvents json.RawMessage `json:"key_events"`
	}
	if err := json.Unmarshal(raw, &nb); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	declLog := write("declaration.json", `{"type":"warded.key-event-log","key_events":`+string(nb.KeyEvents)+`}`)
	type result struct {
		Candidates []struct {
			Status string          `json:"status"`
			Result json.RawMessage `json:"result"`
		} `json:"candidates"`
	}
	candidate := func(out string) (string, string) {
		var r result
		if err := json.Unmarshal([]byte(out), &r); err != nil || len(r.Candidates) != 1 {
			t.Fatalf("result %s", out)
		}
		var c bytes.Buffer
		if err := json.Compact(&c, r.Candidates[0].Result); err != nil {
			t.Fatal(err)
		}
		return r.Candidates[0].Status, c.String()
	}
	if code, out, _ := runCLI(t, nil, "verify-negotiation", "--at", at, neg); code != 0 {
		t.Fatalf("before: %d %s", code, out)
	} else if status, _ := candidate(out); status != "ACCEPTED" {
		t.Fatalf("before: candidate %s", status)
	}
	code, merged, _ := runCLI(t, nil, "keys", "merge", neg, declLog)
	if code != 0 {
		t.Fatalf("merge: %d %q", code, merged)
	}
	code, out, _ := runCLI(t, []byte(merged), "verify-negotiation", "--at", at, "-")
	if code != 0 {
		t.Fatalf("after: %d %s", code, out)
	}
	status, res := candidate(out)
	_, want, _ := runCLI(t, nil, "verify-negotiation", "--at", at, vectorFile(t, "negotiation", "kel-embedded-declaration", "negotiation.json"))
	wantStatus, wantRes := candidate(want)
	if status != "PENDING" || status != wantStatus || res != wantRes {
		t.Fatalf("after: candidate %s %s\nwant %s %s", status, res, wantStatus, wantRes)
	}
	// The first object's own outer key events go down too: merged with a
	// log of bob-w's inception, an identity that no embedded bundle names,
	// kel-outer-declaration gets the same embedded bundles as above, so the
	// candidate is PENDING with the same result, and bob-w's inception
	// goes to the outer key_events alone.
	bob := vectorFile(t, "keys", "inception-alone", "key-event-log.json")
	_, bobMerged, _ := runCLI(t, nil, "keys", "merge", neg, bob)
	var before, viaLog, viaBob struct {
		Agreements json.RawMessage   `json:"agreements"`
		KeyEvents  []json.RawMessage `json:"key_events"`
	}
	_, canon, _ := runCLI(t, raw, "canonicalize", "-")
	if json.Unmarshal([]byte(canon), &before) != nil || json.Unmarshal([]byte(merged), &viaLog) != nil ||
		json.Unmarshal([]byte(bobMerged), &viaBob) != nil {
		t.Fatalf("merged outputs do not parse:\n%s\n%s", merged, bobMerged)
	}
	if bytes.Equal(viaBob.Agreements, before.Agreements) || !bytes.Equal(viaBob.Agreements, viaLog.Agreements) ||
		len(viaBob.KeyEvents) != len(before.KeyEvents)+1 {
		t.Fatalf("bob-w merge: embedded bundles or outer list not as expected:\n%s", bobMerged)
	}
	if code, out, _ := runCLI(t, []byte(bobMerged), "verify-negotiation", "--at", at, "-"); code != 0 {
		t.Fatalf("bob-w merge: %d %s", code, out)
	} else if status, res := candidate(out); status != wantStatus || res != wantRes {
		t.Fatalf("bob-w merge: candidate %s %s\nwant %s %s", status, res, wantStatus, wantRes)
	}
	// Only the embedded bundles that name an identity of the merged list
	// change: in a negotiation bundle whose outer key_events holds
	// alice-w's inception, an embedded bundle naming only a did:key stays
	// byte for byte the same, and one naming alice-w gains key_events.
	var fixed struct {
		KeyEvents []json.RawMessage `json:"key_events"`
	}
	if b, err := os.ReadFile(vectorFile(t, "keys", "fixed-identity", "key-event-log.json")); err != nil || json.Unmarshal(b, &fixed) != nil || len(fixed.KeyEvents) != 1 {
		t.Fatalf("fixed-identity: %v", err)
	}
	const other = `{"agreement":{"participants":[{"actor":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}]}}`
	two := write("two.json", `{"type":"warded.negotiation-bundle","key_events":[`+string(fixed.KeyEvents[0])+`],"agreements":[`+
		other+`,{"agreement":{"participants":[{"actor":"`+aliceW(t)+`"}]}}]}`)
	code, twoMerged, _ := runCLI(t, nil, "keys", "merge", two, bob)
	var got struct {
		Agreements []json.RawMessage `json:"agreements"`
	}
	if code != 0 || json.Unmarshal([]byte(twoMerged), &got) != nil || len(got.Agreements) != 2 {
		t.Fatalf("two embedded bundles: %d %s", code, twoMerged)
	}
	if _, o, _ := runCLI(t, []byte(other), "canonicalize", "-"); string(got.Agreements[0]) != o {
		t.Errorf("an embedded bundle naming no identity changed: %s", got.Agreements[0])
	}
	if !strings.Contains(string(got.Agreements[1]), `"key_events":[`+canonicalOf(t, fixed.KeyEvents[0])+`]`) {
		t.Errorf("the embedded bundle naming alice-w did not gain her inception: %s", got.Agreements[1])
	}
	// Rejections specific to negotiation bundles.
	for _, c := range []struct{ doc, code string }{
		{`{"type":"warded.negotiation-bundle","agreements":{}}`, "E_SCHEMA"},
		{`{"type":"warded.negotiation-bundle","agreements":[{"agreement":{"participants":[{"actor":"` + aliceW(t) + `"}]},"key_events":{}}]}`, "E_SCHEMA"},
	} {
		if code, out, _ := runCLI(t, nil, "keys", "merge", write("neg.json", c.doc), declLog); code != 1 || out != "{\"error\":\""+c.code+"\"}\n" {
			t.Errorf("%s: exit %d, stdout %q", c.doc, code, out)
		}
	}
}

// canonicalOf returns the canonical form of a JSON value.
func canonicalOf(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	code, out, _ := runCLI(t, raw, "canonicalize", "-")
	if code != 0 {
		t.Fatalf("canonicalize %s: exit %d", raw, code)
	}
	return out
}

// aliceW returns the identifier of alice-w, from the fixed-identity
// vector's result.
func aliceW(t *testing.T) string {
	t.Helper()
	_, out, _ := runCLI(t, nil, "keys", vectorFile(t, "keys", "fixed-identity", "key-event-log.json"))
	var r struct {
		Identities []struct {
			Identity string `json:"identity"`
		} `json:"identities"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || len(r.Identities) != 1 {
		t.Fatalf("fixed-identity: %s", out)
	}
	return r.Identities[0].Identity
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
	// warded/0.7 (the previous version) and warded/0.9 are unsupported.
	for _, spec := range []string{"warded/0.7", "warded/0.9"} {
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
