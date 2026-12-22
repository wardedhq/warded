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

func compactJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestSnapshotsVectors runs keys check-snapshot and keys snapshot over the
// snapshots/ vectors: the exact output line, the exit code, and the bytes
// of the file of --out, which is written only on success.
func TestSnapshotsVectors(t *testing.T) {
	n := 0
	for _, p := range indexPaths(t, "snapshots") {
		n++
		dir := filepath.Join(vectors, p)
		var d struct {
			Entry            string          `json:"entry"`
			Identity         string          `json:"identity"`
			Anchor           *string         `json:"anchor"`
			Base             *string         `json:"base"`
			Expected         json.RawMessage `json:"expected"`
			ExpectedSnapshot *string         `json:"expected_snapshot"`
		}
		raw, err := os.ReadFile(filepath.Join(dir, "vector.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		var exp struct{ Error *string }
		if err := json.Unmarshal(d.Expected, &exp); err != nil {
			t.Fatal(err)
		}
		want := 0
		if exp.Error != nil {
			want = 1
		}
		var args []string
		made := filepath.Join(t.TempDir(), "made.json")
		switch d.Entry {
		case "check-snapshot":
			args = []string{"keys", "check-snapshot", filepath.Join(dir, "key-snapshot.json")}
		case "snapshot":
			args = []string{"keys", "snapshot", "--identity", d.Identity, "--out=" + made, filepath.Join(dir, "key-event-log.json")}
			if d.Anchor != nil {
				args = append(args, "--anchor="+*d.Anchor)
			}
			if d.Base != nil {
				args = append(args, "--base", filepath.Join(dir, *d.Base))
			}
		default:
			t.Fatalf("%s: entry %q", p, d.Entry)
		}
		code, out, _ := runCLI(t, nil, args...)
		if code != want || out != compactJSON(t, d.Expected)+"\n" {
			t.Errorf("%s: exit %d, output\n%s\nwant\n%s", p, code, out, d.Expected)
		}
		got, err := os.ReadFile(made)
		switch {
		case d.ExpectedSnapshot == nil:
			if !os.IsNotExist(err) {
				t.Errorf("%s: --out written without success (%v)", p, err)
			}
		case err != nil:
			t.Errorf("%s: %v", p, err)
		default:
			exp, err := os.ReadFile(filepath.Join(dir, *d.ExpectedSnapshot))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, exp) {
				t.Errorf("%s: other snapshot bytes", p)
			}
		}
	}
	if n == 0 {
		t.Fatal("no snapshots vectors")
	}
}

// historyFiles returns the bundle, the log and the snapshot of vectors with
// a supplied key history, and the verification time of both.
func historyFiles(t *testing.T) (logBundle, log, snapBundle, snapshot, at string) {
	t.Helper()
	logBundle = vectorFile(t, "agreement", "kel-history-log-equals-inline", "bundle.json")
	log = vectorFile(t, "agreement", "kel-history-log-equals-inline", "log-1.json")
	snapBundle = vectorFile(t, "agreement", "kel-history-snapshot-only", "bundle.json")
	snapshot = vectorFile(t, "agreement", "kel-history-snapshot-only", "snapshot-1.json")
	return logBundle, log, snapBundle, snapshot, readDesc(t, filepath.Dir(snapBundle)).VerificationTime
}

// TestHistoryArgGrammar pins the options of the supplied key history
// (testvectors/README.md, "Supplied key history"): each any number of times,
// in any position, separate or with "=", "-" at most once over all the
// files of the command.
func TestHistoryArgGrammar(t *testing.T) {
	logBundle, log, snapBundle, snapshot, at := historyFiles(t)
	missing := filepath.Join(t.TempDir(), "missing.json")
	logBytes, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args  []string
		stdin string
		want  int
	}{
		{[]string{logBundle}, "", 2}, // E_KEL_MISSING without the history
		{[]string{"--key-events", log, logBundle}, "", 0},
		{[]string{"--key-events=" + log, logBundle}, "", 0},
		{[]string{logBundle, "--key-events", log}, "", 0},
		{[]string{"--key-events", log, logBundle, "--key-events=" + log}, "", 0},
		{[]string{"--key-snapshot", snapshot, snapBundle}, "", 0},
		{[]string{snapBundle, "--key-snapshot=" + snapshot}, "", 0},
		{[]string{"--key-snapshot", snapshot, "--key-events", log, snapBundle}, "", 0},
		{[]string{"--key-events", "-", logBundle}, string(logBytes), 0},
		{[]string{"--key-events=-", logBundle}, string(logBytes), 0},
		// Usage errors: of the grammar, and of the history itself.
		{[]string{"--key-events", "-", "-"}, string(logBytes), exitUsage},
		{[]string{"--key-events", "-", "--key-snapshot", "-", logBundle}, string(logBytes), exitUsage},
		{[]string{"--key-events", "-", "--key-events", "-", logBundle}, string(logBytes), exitUsage},
		{[]string{logBundle, "--key-events"}, "", exitUsage},
		{[]string{logBundle, "--key-events="}, "", exitUsage},
		{[]string{"--key-events", missing, logBundle}, "", exitUsage},
		{[]string{"--key-snapshot", missing, snapBundle}, "", exitUsage},
		{[]string{"-key-events", log, logBundle}, "", exitUsage},
		{[]string{"--key-snapshots", snapshot, snapBundle}, "", exitUsage},
		{[]string{"--key-snapshot", snapshot, "--key-snapshot", snapshot, snapBundle}, "", exitUsage},
		{[]string{"--key-snapshot", log, snapBundle}, "", exitUsage},
		{[]string{"--key-events", snapshot, snapBundle}, "", exitUsage},
		{[]string{"--key-events", log}, "", exitUsage},
	} {
		args := append([]string{"verify", "--at", at}, c.args...)
		code, out, errOut := runCLI(t, []byte(c.stdin), args...)
		if code != c.want || (out == "") != (code == exitUsage) || (code == exitUsage && errOut == "") {
			t.Errorf("%v: exit %d, want %d (stdout %q, stderr %q)", c.args, code, c.want, out, errOut)
		}
	}
	// The other commands take no key history.
	for _, args := range [][]string{
		{"keys", "--key-events", log, log},
		{"keys", "check-snapshot", "--key-events", log, snapshot},
		{"canonicalize", "--key-events", log, log},
	} {
		if code, out, _ := runCLI(t, nil, args...); code != exitUsage || out != "" {
			t.Errorf("%v: exit %d, stdout %q", args, code, out)
		}
	}
}

// TestKeysSnapshot pins the arguments of keys snapshot and keys
// check-snapshot, --check, and the rolling use of --base and --out on one
// file.
func TestKeysSnapshot(t *testing.T) {
	dir := filepath.Dir(vectorFile(t, "snapshots", "snapshot-tip", "vector.json"))
	log, want := filepath.Join(dir, "key-event-log.json"), filepath.Join(dir, "expected-snapshot.json")
	var d struct {
		Identity string
		Expected json.RawMessage
	}
	raw, err := os.ReadFile(filepath.Join(dir, "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	line := compactJSON(t, d.Expected) + "\n"
	logBytes, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := os.ReadFile(want)
	if err != nil {
		t.Fatal(err)
	}
	id := "--identity=" + d.Identity
	var s struct {
		Records []struct{ Event string }
	}
	if err := json.Unmarshal(wantBytes, &s); err != nil || len(s.Records) < 3 {
		t.Fatalf("%v, %d records", err, len(s.Records))
	}
	early := s.Records[1].Event

	for _, args := range [][]string{{id, log}, {log, "--identity", d.Identity}, {id, "--check", want, log}, {id, "-"}, {id, "--anchor", s.Records[len(s.Records)-1].Event, log}} {
		if code, out, errOut := runCLI(t, logBytes, append([]string{"keys", "snapshot"}, args...)...); code != 0 || out != line {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	// Another snapshot, and a file that is none: exit 1, nothing written.
	tmp := t.TempDir()
	out := filepath.Join(tmp, "out.json")
	for check, says := range map[string]string{
		vectorFile(t, "snapshots", "inception-only", "key-snapshot.json"): "MISMATCH",
		log: "not a key snapshot (E_SCHEMA)",
	} {
		code, printed, errOut := runCLI(t, nil, "keys", "snapshot", id, "--check="+check, "--out", out, log)
		if code != 1 || printed != line || !strings.Contains(errOut, says) {
			t.Errorf("--check %s: exit %d, stdout %q, stderr %q", check, code, printed, errOut)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("--check %s: --out written (%v)", check, err)
		}
	}
	// A relying party that rolls its snapshot in place.
	rolling := filepath.Join(tmp, "rolling.json")
	if code, _, errOut := runCLI(t, nil, "keys", "snapshot", id, "--anchor", early, "--out", rolling, log); code != 0 {
		t.Fatalf("anchor: exit %d, %s", code, errOut)
	}
	if code, printed, _ := runCLI(t, nil, "keys", "snapshot", id, "--base", rolling, "--out", rolling, log); code != 0 || printed != line {
		t.Fatalf("rolling: exit %d, %s", code, printed)
	}
	if got, _ := os.ReadFile(rolling); !bytes.Equal(got, wantBytes) {
		t.Fatal("the rolled snapshot has other bytes")
	}
	// The new file takes the place of an old one, a temporary file that a
	// killed run left behind does not stop it, and a failure leaves every
	// file as it was.
	dirOut := filepath.Join(tmp, "taken")
	if err := os.Mkdir(dirOut, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rolling+".tmp", []byte("left behind"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := os.WriteFile(rolling, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, printed, errOut := runCLI(t, nil, "keys", "snapshot", id, "--out", rolling, log); code != 0 || printed != line {
			t.Fatalf("--out beside a leftover: exit %d, %s%s", code, printed, errOut)
		}
		if got, _ := os.ReadFile(rolling); !bytes.Equal(got, wantBytes) {
			t.Fatal("--out beside a leftover has other bytes")
		}
	}
	if code, printed, errOut := runCLI(t, nil, "keys", "snapshot", id, "--anchor", early, "--out", dirOut, log); code != exitUsage || printed != "" || errOut == "" {
		t.Fatalf("--out that names a directory: exit %d, stdout %q, stderr %q", code, printed, errOut)
	}
	var names []string
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if got := strings.Join(names, " "); got != "rolling.json rolling.json.tmp taken" {
		t.Fatalf("--out leaves %s", got)
	}
	if code, printed, _ := runCLI(t, wantBytes, "keys", "check-snapshot", "-"); code != 0 || !strings.HasPrefix(printed, `{"verdict":"VALID","error":null,"snapshot_id":"sha256:`) {
		t.Fatalf("check-snapshot: exit %d, %s", code, printed)
	}

	for _, args := range [][]string{
		{"snapshot"},
		{"snapshot", log},
		{"snapshot", id},
		{"snapshot", id, log, log},
		{"snapshot", id, id, log},
		{"snapshot", "--identity", testKey(t, "alice"), log},
		{"snapshot", "--identity=", log},
		{"snapshot", id, "--anchor=", log},
		{"snapshot", id, "--anchor", d.Identity, log},
		{"snapshot", id, "--anchor", early, "--anchor", early, log},
		{"snapshot", id, "--base", "-", "-"},
		{"snapshot", id, "--base", filepath.Join(tmp, "missing.json"), log},
		{"snapshot", id, "--check", filepath.Join(tmp, "missing.json"), log},
		{"snapshot", id, "--out", "-", log},
		{"snapshot", id, "--out", filepath.Join(tmp, "missing", "out.json"), log},
		{"snapshot", id, "--at", "2026-12-10T12:00:00Z", log},
		{"snapshot", id, filepath.Join(tmp, "missing.json")},
		{"check-snapshot"},
		{"check-snapshot", want, want},
		{"check-snapshot", "--at=2026-12-10T12:00:00Z", want},
		{"check-snapshot", filepath.Join(tmp, "missing.json")},
	} {
		if code, out, errOut := runCLI(t, logBytes, append([]string{"keys"}, args...)...); code != exitUsage || out != "" || errOut == "" {
			t.Errorf("keys %v: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	// Files named like the commands are given with a path.
	t.Chdir(tmp)
	for _, name := range []string{"snapshot", "check-snapshot"} {
		if err := os.WriteFile(name, logBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if code, printed, _ := runCLI(t, nil, "keys", "./"+name); code != 0 || !strings.HasPrefix(printed, `{"verdict":"VALID"`) {
			t.Errorf("keys ./%s: exit %d, %s", name, code, printed)
		}
	}
}
