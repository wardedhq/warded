// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// snapshotVector is one vector of snapshots/ (testvectors/README.md).
type snapshotVector struct {
	path     string
	Entry    string          `json:"entry"`
	Identity string          `json:"identity"`
	Anchor   *string         `json:"anchor"`
	Expected json.RawMessage `json:"expected"`

	snapshot, log, base, out []byte
}

// readSnapshotVectors loads every snapshots/ vector listed in index.json.
func readSnapshotVectors(tb testing.TB) []snapshotVector {
	tb.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json"))
	if err != nil {
		tb.Fatal(err)
	}
	var index struct{ Snapshots []string }
	if err := json.Unmarshal(raw, &index); err != nil {
		tb.Fatal(err)
	}
	var vs []snapshotVector
	for _, p := range index.Snapshots {
		dir := filepath.Join(vectorsDir, p)
		read := func(name string) []byte {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				tb.Fatal(err)
			}
			return b
		}
		v := snapshotVector{path: p}
		var files struct {
			Base             *string `json:"base"`
			ExpectedSnapshot *string `json:"expected_snapshot"`
		}
		db := read("vector.json")
		if err := errors.Join(json.Unmarshal(db, &v), json.Unmarshal(db, &files)); err != nil {
			tb.Fatal(err)
		}
		switch v.Entry {
		case "check-snapshot":
			v.snapshot = read("key-snapshot.json")
		case "snapshot":
			v.log = read("key-event-log.json")
			if files.Base != nil {
				v.base = read(*files.Base)
			}
			if files.ExpectedSnapshot != nil {
				v.out = read(*files.ExpectedSnapshot)
			}
		default:
			tb.Fatalf("%s: entry %q", p, v.Entry)
		}
		vs = append(vs, v)
	}
	return vs
}

func compact(t testing.TB, raw []byte) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestSnapshotVectors runs CheckKeySnapshot and SnapshotKeyEvents over
// every snapshots/ vector and requires the exact expected result, member
// order included, and the exact bytes of every snapshot made.
func TestSnapshotVectors(t *testing.T) {
	entries := map[string]int{}
	for _, v := range readSnapshotVectors(t) {
		entries[v.Entry]++
		var result any
		if v.Entry == "check-snapshot" {
			result = CheckKeySnapshot(v.snapshot)
		} else {
			anchor := ""
			if v.Anchor != nil {
				anchor = *v.Anchor
			}
			r, err := SnapshotKeyEvents(v.log, v.Identity, anchor, v.base)
			if err != nil {
				t.Errorf("%s: %v", v.path, err)
				continue
			}
			if !bytes.Equal(r.Snapshot, v.out) || (r.Error == nil) != (v.out != nil) {
				t.Errorf("%s: other bytes: %.200s", v.path, r.Snapshot)
			}
			if r.Error == nil {
				if c := CheckKeySnapshot(r.Snapshot); c.Verdict != Valid || *c.SnapshotID != *r.SnapshotID {
					t.Errorf("%s: the snapshot made does not pass CheckKeySnapshot: %+v", v.path, c)
				}
			}
			result = r
		}
		if got, _ := json.Marshal(result); string(got) != compact(t, v.Expected) {
			t.Errorf("%s:\n got: %s\nwant: %s", v.path, got, compact(t, v.Expected))
		}
	}
	if entries["check-snapshot"] < 40 || entries["snapshot"] < 25 {
		t.Errorf("snapshots vectors by entry: %v", entries)
	}
}

// snap runs SnapshotKeyEvents and returns the snapshot, or the code.
func snap(t testing.TB, log []byte, x, anchor string, base []byte) ([]byte, string) {
	t.Helper()
	r, err := SnapshotKeyEvents(log, x, anchor, base)
	if err != nil {
		t.Fatal(err)
	}
	if r.Error != nil {
		return nil, *r.Error
	}
	return r.Snapshot, ""
}

// TestSnapshotRolling checks the properties of RFC-0002 §8.2 on every VALID
// log of keys/ and every identity of it: the snapshot does not depend on
// the order of the log; a snapshot made at any event, then extended with
// the events after it or with all events, is the snapshot of the whole
// (rolling, monotone); an anchor gives a prefix of the records; and an
// older log never takes a snapshot back.
func TestSnapshotRolling(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	chains := 0
	for _, v := range readKeyVectors(t) {
		if VerifyKeyEvents(v.log).Verdict != Valid {
			continue
		}
		root, err := canonical.Parse(v.log)
		if err != nil {
			t.Fatal(err)
		}
		elems, _ := checkLog(root)
		st := Check(elems)
		envs := map[string]canonical.Value{}
		for _, e := range elems {
			p, _ := e.Get("payload")
			envs[EventID(p)] = e
		}
		for _, x := range st.Identities() {
			chains++
			whole, code := snap(t, v.log, x, "", nil)
			if code != "" {
				t.Fatalf("%s: %s", v.path, code)
			}
			shuffled := append([]canonical.Value{}, elems...)
			rng.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })
			if got, _ := snap(t, logOf(shuffled...), x, "", nil); !bytes.Equal(got, whole) {
				t.Fatalf("%s: the order of the log changes the snapshot", v.path)
			}
			s, code := readSnapshot(whole)
			if code != "" {
				t.Fatalf("%s: %s", v.path, code)
			}
			n := len(s.records)
			step := 1 + n/16
			for c := 0; c < n; c += step {
				anchor := s.records[c].id
				base, code := snap(t, v.log, x, anchor, nil)
				if code != "" {
					t.Fatalf("%s: anchor %d: %s", v.path, c, code)
				}
				if cut, _ := readSnapshot(base); !reflect.DeepEqual(ids(cut.records), ids(s.records[:c+1])) {
					t.Fatalf("%s: anchor %d: other records", v.path, c)
				}
				var before, after []canonical.Value
				for i, r := range s.records {
					if i <= c {
						before = append(before, envs[r.id])
					} else {
						after = append(after, envs[r.id])
					}
				}
				for name, log := range map[string][]byte{"the events after it": logOf(after...), "all events": v.log} {
					if got, code := snap(t, log, x, "", base); code != "" || !bytes.Equal(got, whole) {
						t.Fatalf("%s: base at %d and %s: %s", v.path, c, name, code)
					}
				}
				if got, code := snap(t, logOf(before...), x, "", whole); code != "" || !bytes.Equal(got, whole) {
					t.Fatalf("%s: an older log takes the snapshot back (%s)", v.path, code)
				}
			}
		}
	}
	if chains < 20 {
		t.Errorf("only %d chains", chains)
	}
}

func ids(es []*event) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.id
	}
	return out
}

func TestSnapshotArguments(t *testing.T) {
	c := newChain("ann")
	log := logOf(c.envs...)
	for _, bad := range []struct{ id, anchor string }{
		{"", ""}, {did("ann-op-1"), ""}, {strings.ToUpper(c.x), ""}, {c.x[:len(c.x)-1], ""},
		{c.x, "tip"}, {c.x, c.x}, {c.x, strings.ToUpper(c.ids[0])},
	} {
		if r, err := SnapshotKeyEvents(log, bad.id, bad.anchor, nil); !errors.Is(err, ErrInvalidArgument) || !reflect.DeepEqual(r, SnapshotResult{}) {
			t.Errorf("identity %q, anchor %q: %+v, %v", bad.id, bad.anchor, r, err)
		}
	}
	// The arguments are checked before anything else.
	if _, err := SnapshotKeyEvents([]byte("x"), "x", "", []byte("x")); !errors.Is(err, ErrInvalidArgument) {
		t.Error(err)
	}
	r, err := SnapshotKeyEvents(log, c.x, c.ids[0], nil)
	if err != nil || r.Error != nil || *r.Sequence != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	if j, _ := json.Marshal(r); string(j) != `{"error":null,"snapshot_id":"`+*r.SnapshotID+`","sequence":0}` {
		t.Errorf("result %s", j)
	}
	code := EKeySnapshot
	if j, _ := json.Marshal(SnapshotResult{Error: &code}); string(j) != `{"error":"E_KEY_SNAPSHOT","snapshot_id":null,"sequence":null}` {
		t.Errorf("error result %s", j)
	}
	if j, _ := json.Marshal(CheckKeySnapshot([]byte(`{}`))); string(j) != `{"verdict":"INVALID","error":"E_SCHEMA","snapshot_id":null}` {
		t.Errorf("check result %s", j)
	}
}

// TestSnapshotSizeLimit: a snapshot whose warded-jcs-v1 form would exceed
// the size limit of P1 is not made (N5): no verifier could read it.
func TestSnapshotSizeLimit(t *testing.T) {
	c := newChain("max")
	names := func(prefix string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = did(fmt.Sprintf("%s-%d", prefix, i))
		}
		sortStrings(out)
		return out
	}
	first := c.events[0]
	s := Snapshot{Identity: c.x, Records: []Record{{Event: c.ids[0], Nonce: identity.EncodeB64URL(first.Nonce), Key: first.Key, Next: first.Next}}}
	// Fill the snapshot with made-up records: maximal ones, then small ones
	// that commit to max-r, as long as two more of these fit.
	small := Record{Nonce: identity.EncodeB64URL(nonce("small")), Key: did("max-op-small"), Next: Commit(nonce("small"), 1, did("max-r"))}
	large := Record{Nonce: strings.Repeat("A", 86), Key: did("max-op-large"), Next: Commit(nonce("large"), 8, names("max-large-rot", 8)...),
		Compromised: names("max-large-op", 16), Witnesses: &Witnesses{Threshold: 8, Keys: names("max-large-w", 8), MaxAge: 31536000}}
	size := func(r Record) int { r.Event = c.ids[0]; return len(canonical.Encode(r.Value())) + 1 }
	total := len(canonical.Encode(s.Value()))
	fill := func(r Record, reserve int) {
		for total+size(r)+reserve <= canonical.MaxSize {
			r.Event = canonical.HashRef("filler", canonical.Int(int64(len(s.Records))))
			s.Records = append(s.Records, r)
			total += size(r)
		}
	}
	fill(large, 2*size(small))
	fill(small, size(small))
	base := canonical.Encode(s.Value())
	if r := CheckKeySnapshot(base); r.Verdict != Valid || len(base) != total {
		t.Fatalf("base of %d bytes: %+v", len(base), r)
	}
	// One genuine rotation after the last record: small, then with eight
	// digests and eight witnesses.
	last := s.Records[len(s.Records)-1]
	next := func(label string, rots int, w *Witnesses) (canonical.Value, int) {
		e := Event{Kind: KindRotation, Identity: c.x, Sequence: int64(len(s.Records)), Prev: last.Event, Nonce: nonce(label), Key: did("max-new"), Witnesses: w}
		e.Next = Commit(e.Nonce, 1, names("max-next", rots)...)
		r := Record{Nonce: identity.EncodeB64URL(e.Nonce), Key: e.Key, Next: e.Next, Witnesses: w}
		return Sign(e.Value(), key("max-r"), key("max-new")), total + size(r)
	}
	env, need := next("one digest", 1, nil)
	got, code := snap(t, logOf(env), c.x, "", base)
	if code != "" || len(got) != need || need > canonical.MaxSize {
		t.Fatalf("a snapshot of %d bytes, expected %d: %s", len(got), need, code)
	}
	env, need = next("eight digests", 8, large.Witnesses)
	if _, code := snap(t, logOf(env), c.x, "", base); need <= canonical.MaxSize || code != EKeySnapshotLimit {
		t.Fatalf("a snapshot of %d bytes: %q", need, code)
	}
}

// FuzzCheckKeySnapshot checks that CheckKeySnapshot never panics, that its
// result has the shape of RFC-0002 §8.1, and that the snapshot_id does not
// depend on the encoding.
func FuzzCheckKeySnapshot(f *testing.F) {
	for _, v := range readSnapshotVectors(f) {
		for _, b := range [][]byte{v.snapshot, v.out} {
			if len(b) > 0 && len(b) < 64<<10 {
				f.Add(b)
			}
		}
	}
	f.Add([]byte(`{"type":"warded.key-snapshot","identity":"did:warded:","records":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := CheckKeySnapshot(data)
		switch r.Verdict {
		case Valid:
			if r.Error != nil || r.SnapshotID == nil {
				t.Fatalf("VALID shape %+v", r)
			}
			v, err := canonical.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			if again := CheckKeySnapshot(canonical.Encode(v)); !reflect.DeepEqual(r, again) {
				t.Fatalf("the canonical form gives %+v", again)
			}
			// Every record survives the round trip through its event.
			s, _ := readSnapshot(data)
			made := Snapshot{Identity: s.identity}
			for _, e := range s.records {
				made.Records = append(made.Records, e.rec())
			}
			if !bytes.Equal(canonical.Encode(made.Value()), canonical.Encode(v)) {
				t.Fatal("a record is not Rec of its event")
			}
		case Invalid:
			if r.Error == nil || r.SnapshotID != nil {
				t.Fatalf("INVALID shape %+v", r)
			}
		default:
			t.Fatalf("verdict %q", r.Verdict)
		}
	})
}

// FuzzSnapshotKeyEvents checks that SnapshotKeyEvents never panics, is
// deterministic, that what it makes passes CheckKeySnapshot, extends the
// base (monotone) and is a fixed point: the same log over the snapshot
// made gives it again.
func FuzzSnapshotKeyEvents(f *testing.F) {
	for _, v := range readSnapshotVectors(f) {
		if v.Entry == "snapshot" && len(v.log)+len(v.base) < 64<<10 {
			anchor := ""
			if v.Anchor != nil {
				anchor = *v.Anchor
			}
			f.Add(v.log, v.Identity, anchor, v.base)
		}
	}
	for _, v := range readKeyVectors(f) {
		if r := VerifyKeyEvents(v.log); len(v.log) < 64<<10 && len(r.Identities) > 0 {
			f.Add(v.log, r.Identities[0].Identity, "", []byte(nil))
		}
	}
	f.Fuzz(func(t *testing.T, log []byte, id, anchor string, base []byte) {
		if len(base) == 0 {
			base = nil
		}
		r, err := SnapshotKeyEvents(log, id, anchor, base)
		if err != nil {
			if !errors.Is(err, ErrInvalidArgument) || (identity.IsDIDWarded(id) && (anchor == "" || canonical.IsHashRef(anchor))) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if again, _ := SnapshotKeyEvents(log, id, anchor, base); !reflect.DeepEqual(r, again) {
			t.Fatal("non-deterministic result")
		}
		if r.Error != nil {
			if r.SnapshotID != nil || r.Sequence != nil || r.Snapshot != nil {
				t.Fatalf("error shape %+v", r)
			}
			return
		}
		s, code := readSnapshot(r.Snapshot)
		if code != "" || s.id != *r.SnapshotID || s.identity != id || int64(len(s.records)) != *r.Sequence+1 {
			t.Fatalf("snapshot made: %s, %+v", code, r)
		}
		if anchor != "" {
			if s.records[len(s.records)-1].id != anchor {
				t.Fatal("the last record is not the anchor")
			}
			return
		}
		if base != nil {
			b, _ := readSnapshot(base)
			if len(b.records) > len(s.records) || !reflect.DeepEqual(ids(b.records), ids(s.records[:len(b.records)])) {
				t.Fatal("the snapshot does not extend its base")
			}
		}
		if again, _ := SnapshotKeyEvents(log, id, "", r.Snapshot); !bytes.Equal(again.Snapshot, r.Snapshot) {
			t.Fatalf("not a fixed point: %+v", again)
		}
	})
}
