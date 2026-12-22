// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

func testKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("warded-witness test key " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func testDID(name string) string {
	return identity.EncodeDIDKey(testKey(name).Public().(ed25519.PublicKey))
}

func testNonce(label string) []byte {
	sum := sha256.Sum256([]byte("warded-witness test nonce " + label))
	return sum[:16]
}

// chain builds the key events of one identity: event n has the op key
// <name>-op-n and commits to the one rotation key <name>-rot-n.
type chain struct {
	name string
	x    string
	ids  []string
	envs []canonical.Value
}

func newChain(name string, w *keylog.Witnesses) *chain {
	c := &chain{name: name}
	e := keylog.Event{Kind: keylog.KindInception, Nonce: testNonce(name + " 0"), Key: testDID(name + "-op-0"), Witnesses: w}
	e.Next = keylog.Commit(e.Nonce, 1, testDID(name+"-rot-0"))
	p := e.Value()
	c.x = keylog.Identity(p)
	c.ids = append(c.ids, keylog.EventID(p))
	c.envs = append(c.envs, keylog.Sign(p, testKey(name+"-op-0")))
	return c
}

// child returns a rotation from event n-1. Another label gives another
// rotation from the same parent.
func (c *chain) child(n int, label string, w *keylog.Witnesses) canonical.Value {
	op, rot := fmt.Sprintf("%s-op-%d%s", c.name, n, label), fmt.Sprintf("%s-rot-%d%s", c.name, n, label)
	e := keylog.Event{Kind: keylog.KindRotation, Identity: c.x, Sequence: int64(n), Prev: c.ids[n-1],
		Nonce: testNonce(fmt.Sprintf("%s %d %s", c.name, n, label)), Key: testDID(op), Witnesses: w}
	e.Next = keylog.Commit(e.Nonce, 1, testDID(rot))
	return keylog.Sign(e.Value(), testKey(fmt.Sprintf("%s-rot-%d", c.name, n-1)), testKey(op))
}

func (c *chain) rotate(w *keylog.Witnesses) {
	env := c.child(len(c.ids), "", w)
	p, _ := env.Get("payload")
	c.ids = append(c.ids, keylog.EventID(p))
	c.envs = append(c.envs, env)
}

func by(maxAge int64, dids ...string) *keylog.Witnesses {
	dids = slices.Clone(dids)
	slices.Sort(dids)
	return &keylog.Witnesses{Threshold: 1, Keys: dids, MaxAge: maxAge}
}

func logOf(events ...canonical.Value) string {
	return string(canonical.Encode(keylog.Log(events...)))
}

// tool runs the command on one witness directory with a settable clock.
type tool struct {
	t   *testing.T
	dir string
	did string
	at  time.Time
}

func newTool(t *testing.T) *tool {
	t.Helper()
	w := &tool{t: t, dir: filepath.Join(t.TempDir(), "witness"), at: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)}
	out, _ := w.run(0, "", "init", "--dir", w.dir)
	w.did = strings.TrimSuffix(out, "\n")
	if _, err := identity.ValidateDIDKey(w.did); err != nil {
		t.Fatalf("init printed %q: %v", out, err)
	}
	return w
}

func (w *tool) run(code int, stdin string, args ...string) (stdout, stderr string) {
	w.t.Helper()
	var out, errb bytes.Buffer
	if got := run(args, strings.NewReader(stdin), &out, &errb, func() time.Time { return w.at }); got != code {
		w.t.Fatalf("%v: exit %d, want %d\nstdout %s\nstderr %s", args, got, code, out.String(), errb.String())
	}
	return out.String(), errb.String()
}

// sign gives log to the witness and checks the exit code, the heads that
// it attests and what stderr says ("" for nothing at all).
func (w *tool) sign(code int, log, says string, heads ...string) []canonical.Value {
	w.t.Helper()
	return w.signAll(code, []string{log}, says, heads...)
}

// signAll is sign with several logs: files, but the last on standard input.
func (w *tool) signAll(code int, logs []string, says string, heads ...string) []canonical.Value {
	w.t.Helper()
	args, last := []string{"sign", "--dir", w.dir}, len(logs)-1
	for i, log := range logs[:last] {
		path := filepath.Join(w.t.TempDir(), fmt.Sprintf("log-%d.json", i))
		if err := os.WriteFile(path, []byte(log), 0o600); err != nil {
			w.t.Fatal(err)
		}
		args = append(args, path)
	}
	out, errs := w.run(code, logs[last], append(args, "-")...)
	v, err := canonical.Parse([]byte(out))
	if err != nil || v.Kind != canonical.KindArray {
		w.t.Fatalf("sign printed %q: %v", out, err)
	}
	var got []string
	for _, cp := range v.Elems {
		p, _ := cp.Get("payload")
		h, _ := p.Get("head")
		got = append(got, h.Str)
		at, _ := p.Get("issued_at")
		if want := w.at.UTC().Format(time.RFC3339); at.Str != want {
			w.t.Fatalf("issued_at %s, want %s", at.Str, want)
		}
	}
	if !slices.Equal(got, heads) {
		w.t.Fatalf("signed %v, want %v (stderr %s)", got, heads, errs)
	}
	if (says == "") != (errs == "") || !strings.Contains(errs, says) {
		w.t.Fatalf("stderr %q, want %q", errs, says)
	}
	// The verifier side accepts every checkpoint that the tool prints.
	if _, notes, c := keylog.CheckCheckpoints(v.Elems); c != "" || len(notes) != 0 {
		w.t.Fatalf("CheckCheckpoints: %s %v", c, notes)
	}
	return v.Elems
}

func (w *tool) show() []summary {
	w.t.Helper()
	out, _ := w.run(0, "", "show", "--dir="+w.dir)
	var v struct {
		Witness    string    `json:"witness"`
		Identities []summary `json:"identities"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || v.Witness != w.did {
		w.t.Fatalf("show printed %s: %v", out, err)
	}
	return v.Identities
}

func (w *tool) stateFile(x, ext string) string {
	return filepath.Join(w.dir, "state", strings.TrimPrefix(x, "did:warded:")+ext)
}

// TestInit: a private key file, which a second init never replaces.
func TestInit(t *testing.T) {
	w := newTool(t)
	path := filepath.Join(w.dir, "key")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v, %v", fi.Mode(), err)
	}
	if out, _ := w.run(exitUsage, "", "init", "--dir", w.dir); out != "" {
		t.Fatalf("second init printed %s", out)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("init replaced the key")
	}
	if got := w.show(); len(got) != 0 {
		t.Fatalf("new witness follows %v", got)
	}
}

// TestSignIsFresh: the checkpoint of a designated witness makes the key
// state fresh, a later run renews it, and show reports the last one.
func TestSignIsFresh(t *testing.T) {
	w := newTool(t)
	c := newChain("alice", by(3600, w.did))
	c.rotate(by(3600, w.did))
	st := keylog.Check(c.envs)
	fresh := func(cps []canonical.Value) keylog.Freshness {
		cs, _, _ := keylog.CheckCheckpoints(cps)
		return st.KeyFresh(c.x, cs, "2026-12-10T10:30:00Z")
	}
	cps := w.sign(0, logOf(c.envs...), "", c.ids[1])
	if f := fresh(cps); f.Kind != "stale" {
		t.Fatalf("90 minutes later: %+v", f)
	}
	// Renewal, from a log that holds nothing new (WO-7).
	w.at = w.at.Add(45 * time.Minute)
	cps = w.sign(0, logOf(c.envs[1]), "", c.ids[1])
	if f := fresh(cps); f.Kind != "fresh" || f.At != "2026-12-10T09:45:00Z" {
		t.Fatalf("after the renewal: %+v", f)
	}
	got := w.show()
	if len(got) != 1 || got[0].Identity != c.x || *got[0].Head != c.ids[1] || *got[0].Sequence != 1 ||
		*got[0].IssuedAt != "2026-12-10T09:45:00Z" || got[0].Fork != nil {
		t.Fatalf("show: %+v", got)
	}
}

// TestSignTruncatesTheClock: issued_at is never later than the clock.
func TestSignTruncatesTheClock(t *testing.T) {
	w := newTool(t)
	c := newChain("alice", by(3600, w.did))
	w.at = time.Date(2026, 12, 10, 10, 0, 0, 999999999, time.FixedZone("", 3600))
	cps := w.sign(0, logOf(c.envs...), "", c.ids[0])
	p, _ := cps[0].Get("payload")
	if at, _ := p.Get("issued_at"); at.Str != "2026-12-10T09:00:00Z" {
		t.Fatalf("issued_at %s", at.Str)
	}
}

// TestSignDesignation is WO-2: only for a tip that designates the witness,
// or once for the tip that removes it.
func TestSignDesignation(t *testing.T) {
	w := newTool(t)
	other := testDID("other-witness")
	never := newChain("bob", by(3600, other))
	w.sign(0, logOf(never.envs...), "neither its latest key event nor")
	plain := newChain("carol", nil)
	w.sign(0, logOf(plain.envs...), "neither its latest key event nor")

	c := newChain("alice", by(3600, w.did))
	w.sign(0, logOf(c.envs...), "", c.ids[0])
	c.rotate(by(3600, other))
	w.sign(0, logOf(c.envs...), "", c.ids[1])
	w.sign(0, logOf(c.envs...), "already attested it")
	c.rotate(nil)
	w.sign(0, logOf(c.envs...), "neither its latest key event nor")
	c.rotate(by(3600, w.did, other))
	w.sign(0, logOf(c.envs[3]), "", c.ids[3])
}

// TestSignSeveralIdentities: one refusal does not stop the others, and the
// checkpoints are in the order of the identifiers.
func TestSignSeveralIdentities(t *testing.T) {
	w := newTool(t)
	a, b, gap := newChain("alice", by(3600, w.did)), newChain("bob", by(3600, w.did)), newChain("dave", by(3600, w.did))
	gap.rotate(by(3600, w.did))
	first, second := a, b
	if b.x < a.x {
		first, second = b, a
	}
	w.sign(1, logOf(second.envs[0], gap.envs[1], first.envs[0]), gap.x+": refused: its key events give E_KEL_MISSING",
		first.ids[0], second.ids[0])
	if got := w.show(); len(got) != 2 {
		t.Fatalf("the refused key event was kept: %+v", got)
	}
}

// TestSignNeverGoesBack is WO-3: an older log does not bring back an older
// head.
func TestSignNeverGoesBack(t *testing.T) {
	w := newTool(t)
	c := newChain("alice", by(3600, w.did))
	c.rotate(by(3600, w.did))
	w.sign(0, logOf(c.envs...), "", c.ids[1])
	w.sign(0, logOf(c.envs[0]), "", c.ids[1])
}

// TestSignFork is WO-4: after a fork the witness never signs again for the
// identity, whichever branch it is given, and keeps both events.
func TestSignFork(t *testing.T) {
	w := newTool(t)
	c := newChain("alice", by(3600, w.did))
	c.rotate(by(3600, w.did))
	w.sign(0, logOf(c.envs...), "", c.ids[1])
	twin := c.child(1, "-twin", by(3600, w.did))
	w.sign(1, logOf(twin), "fork: two key events at sequence 1")
	w.sign(1, logOf(c.envs...), "fork: two key events at sequence 1")
	c.rotate(by(3600, w.did))
	w.sign(1, logOf(c.envs[2]), "fork: two key events at sequence 1")
	got := w.show()
	if len(got) != 1 || got[0].Fork == nil || *got[0].Fork != 1 || *got[0].Head != c.ids[1] {
		t.Fatalf("show: %+v", got)
	}
	// The state file is a key event log that proves the fork.
	evidence, err := os.ReadFile(w.stateFile(c.x, ".json"))
	if err != nil {
		t.Fatal(err)
	}
	r := keylog.VerifyKeyEvents(evidence)
	if r.Verdict != keylog.Indeterminate || *r.Error != keylog.EKELDuplicity {
		t.Fatalf("evidence: %+v", r)
	}
}

// TestSignLostState is WO-5: a state that lacks the last head signed is
// not signed over until the full log comes back.
func TestSignLostState(t *testing.T) {
	w := newTool(t)
	c := newChain("alice", by(3600, w.did))
	c.rotate(by(3600, w.did))
	w.sign(0, logOf(c.envs...), "", c.ids[1])
	lose := func(x string) {
		t.Helper()
		if err := errors.Join(os.Remove(w.stateFile(x, ".json")), os.Remove(w.stateFile(x, ".snapshot"))); err != nil {
			t.Fatal(err)
		}
	}
	lose(c.x)
	w.sign(1, logOf(c.envs[0]), "the state was lost")
	if got := w.show(); len(got) != 1 || *got[0].Head != c.ids[1] {
		t.Fatalf("show: %+v", got)
	}
	w.sign(0, logOf(c.envs...), "", c.ids[1])
	// A log of another branch than the one that was attested: refused for
	// the same reason, and a fork as soon as the attested branch is back.
	lose(c.x)
	w.sign(1, logOf(c.envs[0], c.child(1, "-twin", by(3600, w.did))), "the state was lost")
	w.sign(1, logOf(c.envs...), "fork: two key events at sequence 1")
}

// logsOf divides the key events of c into logs of at most n.
func (c *chain) logsOf(n int) []string {
	var out []string
	for part := range slices.Chunk(c.envs, n) {
		out = append(out, logOf(part...))
	}
	return out
}

// TestSignLongHistory follows an identity whose history does not fit in one
// key event log (WO-1): all its logs in one run, then the new events alone.
// The snapshot of the witness is the one that anybody makes from the logs,
// and the log files together hold every key event accepted.
func TestSignLongHistory(t *testing.T) {
	w := newTool(t)
	c := newChain("alice", by(3600, w.did))
	grow := func(n int) {
		for len(c.envs) < n {
			c.rotate(by(3600, w.did))
		}
	}
	snapshot := func() []byte {
		t.Helper()
		var base []byte
		for _, log := range c.logsOf(100) {
			r, err := keylog.SnapshotKeyEvents([]byte(log), c.x, "", base)
			if err != nil || r.Error != nil {
				t.Fatalf("%+v, %v", r, err)
			}
			base = r.Snapshot
		}
		return base
	}
	grow(300)
	logs := c.logsOf(256)
	w.signAll(1, []string{logs[1], logs[0]}, "refused: its key events give E_KEL_MISSING")
	if got := w.show(); len(got) != 0 {
		t.Fatalf("something was kept: %+v", got)
	}
	// One checkpoint, of the last head only.
	w.signAll(0, logs, "", c.ids[299])
	grow(520)
	w.sign(0, logOf(c.envs[300:520]...), "", c.ids[519])
	w.signAll(0, c.logsOf(256), "", c.ids[519])
	got, err := os.ReadFile(w.stateFile(c.x, ".snapshot"))
	if err != nil || !bytes.Equal(got, snapshot()) {
		t.Fatalf("the state is not the key snapshot of the logs (%v)", err)
	}
	seen := map[string]bool{}
	for _, name := range []string{"-1.json", "-2.json", ".json"} {
		data, err := os.ReadFile(w.stateFile(c.x, name))
		if err != nil {
			t.Fatal(err)
		}
		v, err := canonical.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if r := keylog.VerifyKeyEvents(data); r.Verdict == keylog.Invalid {
			t.Fatalf("%s: %+v", name, r)
		}
		list, _ := v.Get("key_events")
		for _, e := range list.Elems {
			p, _ := e.Get("payload")
			seen[keylog.EventID(p)] = true
		}
	}
	if len(seen) != 520 {
		t.Fatalf("the log files hold %d key events", len(seen))
	}
	// A key snapshot has at most 1024 records (RFC-0002 §8.2 N5): the
	// witness follows the identity up to there.
	grow(1025)
	w.signAll(0, []string{logOf(c.envs[520:770]...), logOf(c.envs[770:1024]...)}, "", c.ids[1023])
	w.sign(1, logOf(c.envs[1024]), "refused: its key events give E_KEY_SNAPSHOT_LIMIT")
	w.sign(0, logOf(c.envs[1023]), "", c.ids[1023])
	// A fork far below the last head, whose other side is in an older log
	// file, ends the attestations for good (WO-4).
	w.sign(1, logOf(c.child(7, "-twin", nil)), "fork: two key events at sequence 7")
	w.sign(1, logOf(c.envs[1023]), "fork: two key events at sequence 7")
	if got := w.show(); len(got) != 1 || got[0].Fork == nil || *got[0].Fork != 7 || *got[0].Sequence != 1023 {
		t.Fatalf("show: %+v", got)
	}
	// Without its snapshot, the last log file alone is not a chain: only the
	// operator can put that right.
	if err := os.Remove(w.stateFile(c.x, ".snapshot")); err != nil {
		t.Fatal(err)
	}
	w.sign(1, logOf(c.envs[0]), "give E_KEL_MISSING: part of the state was lost")
}

// TestSignInterrupted: a run that wrote key events and no snapshot is
// completed by the next one, whatever that one is given.
func TestSignInterrupted(t *testing.T) {
	w := newTool(t)
	c := newChain("alice", by(3600, w.did))
	w.sign(0, logOf(c.envs...), "", c.ids[0])
	c.rotate(by(3600, w.did))
	if err := os.WriteFile(w.stateFile(c.x, ".json"), []byte(logOf(c.envs...)), 0o600); err != nil {
		t.Fatal(err)
	}
	w.sign(0, logOf(c.envs[0]), "", c.ids[1])
	if err := os.Remove(w.stateFile(c.x, ".snapshot")); err != nil {
		t.Fatal(err)
	}
	c.rotate(by(3600, w.did))
	w.sign(0, logOf(c.envs[2]), "", c.ids[2])
	// A damaged snapshot is not replaced: the operator decides.
	if err := os.WriteFile(w.stateFile(c.x, ".snapshot"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.sign(1, logOf(c.envs...), "not a key snapshot: E_SCHEMA")
}

// TestSignRecordsFirst is WO-5: the record of a checkpoint is on disk when
// the checkpoint is printed, and a state that cannot be written signs
// nothing.
func TestSignRecordsFirst(t *testing.T) {
	w := newTool(t)
	c := newChain("alice", by(3600, w.did))
	w.sign(0, logOf(c.envs...), "", c.ids[0])
	w.at = w.at.Add(time.Hour)
	w.sign(0, logOf(c.envs...), "", c.ids[0])
	data, err := os.ReadFile(w.stateFile(c.x, ".signed"))
	want := `{"head":"` + c.ids[0] + `","sequence":0,"issued_at":"2026-12-10T09:00:00Z"}` + "\n" +
		`{"head":"` + c.ids[0] + `","sequence":0,"issued_at":"2026-12-10T10:00:00Z"}` + "\n"
	if err != nil || string(data) != want {
		t.Fatalf("records %s, %v", data, err)
	}
	if err := os.WriteFile(w.stateFile(c.x, ".signed"), []byte(want+`{"head":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	w.sign(1, logOf(c.envs...), "damaged record")
	if err := os.RemoveAll(filepath.Join(w.dir, "state")); err != nil {
		t.Fatal(err)
	}
	w.sign(1, logOf(c.envs...), c.x+": refused:")
}

// TestSignClock is WO-6: a clock behind the last checkpoint signs nothing.
func TestSignClock(t *testing.T) {
	w := newTool(t)
	c := newChain("alice", by(3600, w.did))
	w.sign(0, logOf(c.envs...), "", c.ids[0])
	w.sign(0, logOf(c.envs...), "", c.ids[0]) // the same second
	w.at = w.at.Add(-time.Second)
	w.sign(1, logOf(c.envs...), "before the last checkpoint signed")
	w.at = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	w.sign(1, logOf(c.envs...), "not a timestamp")
}

// TestSignRejectsTheLog is WO-1: a log that is INVALID, or that holds an
// element that no identity can be charged with, attests nothing at all.
func TestSignRejectsTheLog(t *testing.T) {
	w := newTool(t)
	c, d := newChain("alice", by(3600, w.did)), newChain("bob", by(3600, w.did))
	c.rotate(by(3600, w.did))
	forged := c.child(2, "", by(3600, w.did)).Clone()
	sigs, _ := forged.Get("signatures")
	sigs.Elems[0].Set("value", canonical.String(identity.EncodeB64URL(make([]byte, 64))))
	reserved := canonical.Object(canonical.M("payload", canonical.Object(
		canonical.M("type", canonical.String("warded.key-event.future")))), canonical.M("signatures", canonical.Array()))
	for _, x := range []struct{ log, says string }{
		{logOf(c.envs[0], c.envs[1], forged, d.envs[0]), "nothing signed: key event log 1 is INVALID E_SIGNATURE"},
		{logOf(c.envs[0], reserved), "nothing signed: key event log 1 is INDETERMINATE E_UNSUPPORTED_KEY_EVENT"},
		{"{", "nothing signed: key event log 1 is INVALID E_JSON"},
		{`{"type":"warded.bundle"}`, "nothing signed: key event log 1 is INVALID E_SCHEMA"},
	} {
		w.sign(1, x.log, x.says)
	}
	// One such log among several refuses them all.
	w.signAll(1, []string{logOf(d.envs...), "{"}, "nothing signed: key event log 2 is INVALID E_JSON")
	if got := w.show(); len(got) != 0 {
		t.Fatalf("something was kept: %+v", got)
	}
	w.sign(0, logOf(), "")
	// An event that only the state shows to be bad is refused alone.
	w.sign(0, logOf(c.envs...), "", c.ids[1])
	bad := keylog.Event{Kind: keylog.KindRotation, Identity: c.x, Sequence: 2, Prev: c.ids[1], Nonce: testNonce("bad"),
		Key: testDID("bad-op"), Witnesses: by(3600, w.did)}
	bad.Next = keylog.Commit(bad.Nonce, 1, testDID("bad-rot"))
	w.sign(1, logOf(keylog.Sign(bad.Value(), testKey("bad-op"), testKey("thief"))), "refused: its key events give E_KEY_SNAPSHOT_CONFLICT")
	w.sign(0, logOf(c.envs[1]), "", c.ids[1])
}

// TestUsage: arguments, and directories that sign must not use.
func TestUsage(t *testing.T) {
	w := newTool(t)
	log := logOf(newChain("alice", by(3600, w.did)).envs...)
	for _, args := range [][]string{
		{},
		{"help"},
		{"init"},
		{"init", "--dir"},
		{"init", "--dir", "a", "--dir", "b"},
		{"init", "--dir", "a", "b"},
		{"init", "--dir="},
		{"show", "--dir", w.dir, "x"},
		{"show", "--dir", filepath.Join(w.dir, "absent")},
		{"sign", "--dir", w.dir},
		{"sign", "--dir", w.dir, "-", "-"},
		{"sign", "--dir", w.dir, "--time", "2026-12-10T09:00:00Z", "-"},
		{"sign", "--dir", w.dir, filepath.Join(w.dir, "absent.json")},
		{"sign", "--dir", filepath.Join(w.dir, "absent"), "-"},
	} {
		if out, errs := w.run(exitUsage, log, args...); out != "" || errs == "" {
			t.Fatalf("%v: stdout %q, stderr %q", args, out, errs)
		}
	}
	lock := filepath.Join(w.dir, "lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errs := w.run(exitUsage, log, "sign", "--dir", w.dir, "-"); !strings.Contains(errs, "another run") {
		t.Fatalf("locked directory: %s", errs)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	w.run(0, log, "sign", "--dir", w.dir, "-")
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Fatalf("sign left its lock: %v", err)
	}
	path := filepath.Join(w.dir, "key")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, errs := w.run(exitUsage, log, "sign", "--dir", w.dir, "-"); !strings.Contains(errs, "other users") {
			t.Fatalf("readable key: %s", errs)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, []byte("AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errs := w.run(exitUsage, log, "sign", "--dir", w.dir, "-"); !strings.Contains(errs, "not a witness key") {
		t.Fatalf("damaged key: %s", errs)
	}
}
