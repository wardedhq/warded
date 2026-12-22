// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// bundleVector is one agreement/, negotiation/ or request/ vector, whatever
// its category.
type bundleVector struct {
	path  string
	kind  string // the category directory
	at    string
	input []byte
	hist  keylog.History
	usage bool
}

// bundleVectors loads every vector of the three bundle categories.
func bundleVectors(t testing.TB) []bundleVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index map[string]json.RawMessage
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	var out []bundleVector
	for _, c := range []struct{ kind, file string }{{"agreement", "bundle.json"}, {"negotiation", "negotiation.json"}, {"request", "request-bundle.json"}} {
		var paths []string
		if err := json.Unmarshal(index[c.kind], &paths); err != nil || len(paths) == 0 {
			t.Fatalf("no %s vectors: %v", c.kind, err)
		}
		for _, p := range paths {
			dir := filepath.Join(vectorsDir, p)
			var d struct {
				VerificationTime string `json:"verification_time"`
				historyDescriptor
			}
			db, err := os.ReadFile(filepath.Join(dir, "vector.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(db, &d); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(filepath.Join(dir, c.file))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, bundleVector{path: p, kind: c.kind, at: d.VerificationTime, input: b, hist: d.history(t, dir), usage: d.ExpectedUsageError})
		}
	}
	return out
}

// run verifies input with the entry point of the vector's category and
// returns the JSON of the result.
func (v bundleVector) run(input []byte, at string, h keylog.History) (string, error) {
	var r any
	var err error
	switch v.kind {
	case "agreement":
		r, err = VerifyWithHistory(input, at, h)
	case "negotiation":
		r, err = VerifyNegotiationWithHistory(input, at, h)
	default:
		r, err = VerifyRequestWithHistory(input, at, h)
	}
	j, _ := json.Marshal(r)
	return string(j), err
}

// TestHistoryUsageErrors runs every vector whose supplied key history is a
// usage error (RFC-0002 §6.6, RFC-0004 §8.1): no result, whatever the
// bundle and the verification time; an invalid time comes first.
func TestHistoryUsageErrors(t *testing.T) {
	kinds := map[string]int{}
	for _, v := range bundleVectors(t) {
		if !v.usage {
			continue
		}
		kinds[v.kind]++
		empty, _ := v.run([]byte("x"), "not a time", keylog.History{})
		for _, at := range []string{v.at, "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z"} {
			for _, input := range [][]byte{v.input, []byte("not JSON"), []byte(`{"spec":"warded/0.9"}`)} {
				if j, err := v.run(input, at, v.hist); !errors.Is(err, ErrInvalidHistory) || j != empty {
					t.Errorf("%s at %s: %v, %.200s", v.path, at, err, j)
				}
			}
		}
		if _, err := v.run(v.input, "2026-12-08", v.hist); !errors.Is(err, ErrInvalidTime) {
			t.Errorf("%s: an invalid time gives %v", v.path, err)
		}
		if _, err := v.run(v.input, v.at, keylog.History{}); err != nil {
			t.Errorf("%s without the history: %v", v.path, err)
		}
	}
	if kinds["agreement"] < 15 || kinds["negotiation"] == 0 || kinds["request"] == 0 {
		t.Errorf("usage error vectors: %v", kinds)
	}
}

// bundlesOf returns pointers to every bundle of a parsed vector input that
// may have key_events: the input itself, and the embedded agreement
// bundles.
func bundlesOf(kind string, v *canonical.Value) []*canonical.Value {
	out := []*canonical.Value{v}
	for i := range v.Members {
		m := &v.Members[i]
		switch {
		case kind == "negotiation" && m.Name == "agreements" && m.Value.Kind == canonical.KindArray:
			for j := range m.Value.Elems {
				if m.Value.Elems[j].Kind == canonical.KindObject {
					out = append(out, &m.Value.Elems[j])
				}
			}
		case kind == "request" && m.Name == "agreement" && m.Value.Kind == canonical.KindObject:
			out = append(out, &m.Value)
		}
	}
	return out
}

// keyEventsOf returns the key events of a bundle, and whether it can be
// relocated: key_events absent or an array.
func keyEventsOf(b canonical.Value) ([]canonical.Value, bool) {
	ke, ok := b.Get("key_events")
	if !ok {
		return nil, true
	}
	return ke.Elems, ke.Kind == canonical.KindArray
}

// TestHistoryRelocation checks theorem E1 of RFC-0002 §5.12 on every vector
// whose bundles carry key events: with the union of these events in every
// bundle, and with none in any bundle and the union supplied as key event
// logs, the results are identical, byte for byte. When the union is INVALID
// on its own (VerifyKeyEvents), supplying it is a usage error.
func TestHistoryRelocation(t *testing.T) {
	compared, usage := map[string]int{}, 0
	for _, v := range bundleVectors(t) {
		if v.usage || len(v.hist.Snapshots) > 0 {
			continue
		}
		root, err := canonical.Parse(v.input)
		if err != nil || root.Kind != canonical.KindObject {
			continue
		}
		var union []canonical.Value
		copies := map[string]string{}
		ok := true
		for _, b := range bundlesOf(v.kind, &root) {
			es, fine := keyEventsOf(*b)
			ok = ok && fine
			for _, e := range es {
				c := string(canonical.Encode(e))
				id := c
				if p, has := e.Get("payload"); has && e.Kind == canonical.KindObject {
					id = keylog.EventID(p)
				}
				if first, seen := copies[id]; !seen {
					copies[id] = c
					union = append(union, e)
				} else if first != c {
					ok = false // two copies of one event: supplying both is a usage error
				}
			}
		}
		if !ok || len(union) == 0 || len(union) > keylog.MaxEvents {
			continue
		}
		in, out := root.Clone(), root.Clone()
		for _, b := range bundlesOf(v.kind, &in) {
			b.Set("key_events", canonical.Array(union...))
		}
		for _, b := range bundlesOf(v.kind, &out) {
			b.Delete("key_events")
		}
		if len(canonical.Encode(in)) > canonical.MaxSize {
			continue
		}
		var logs [][]byte
		for _, half := range [][]canonical.Value{union[len(union)/2:], union[:len(union)/2]} {
			logs = append(logs, canonical.Encode(keylog.Log(half...)))
		}
		inlined, err := v.run(canonical.Encode(in), v.at, keylog.History{})
		if err != nil {
			t.Fatal(err)
		}
		supplied, err := v.run(canonical.Encode(out), v.at, keylog.History{Logs: logs})
		if keylog.VerifyKeyEvents(canonical.Encode(keylog.Log(union...))).Verdict == keylog.Invalid {
			if !errors.Is(err, ErrInvalidHistory) {
				t.Errorf("%s: an INVALID union is no usage error: %v", v.path, err)
			}
			usage++
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", v.path, err)
			continue
		}
		if inlined != supplied {
			t.Errorf("%s: supplied and inlined key events differ\n supplied: %s\n inlined:  %s", v.path, supplied, inlined)
		}
		compared[v.kind]++
	}
	t.Logf("compared %v, %d usage errors", compared, usage)
	if compared["agreement"] < 100 || compared["negotiation"] < 30 || compared["request"] < 25 || usage < 5 {
		t.Errorf("compared %v, %d usage errors", compared, usage)
	}
}

// withoutSnapshots drops every key_snapshots member of a result.
func withoutSnapshots(t testing.TB, result string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(result), &v); err != nil {
		t.Fatal(err)
	}
	var strip func(any)
	strip = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			delete(x, "key_snapshots")
			for _, e := range x {
				strip(e)
			}
		case []any:
			for _, e := range x {
				strip(e)
			}
		}
	}
	strip(v)
	return v
}

// TestHistoryCut checks theorem E2 of RFC-0002 §5.12 on every vector whose
// key events, taken together, are a VALID log without a fork: for each
// identity and each event of its chain, the key snapshot up to that event,
// with the later events, the sealing rotations and the events of the other
// identities supplied as a log, gives the result of the whole log, but for
// key_snapshots.
func TestHistoryCut(t *testing.T) {
	cuts, snapshots := 0, 0
	for _, v := range bundleVectors(t) {
		if v.usage || len(v.hist.Snapshots) > 0 {
			continue
		}
		root, err := canonical.Parse(v.input)
		if err != nil || root.Kind != canonical.KindObject {
			continue
		}
		var union []canonical.Value
		seen := map[string]bool{}
		ok := true
		for _, b := range bundlesOf(v.kind, &root) {
			es, fine := keyEventsOf(*b)
			ok = ok && fine
			for _, e := range es {
				if c := string(canonical.Encode(e)); !seen[c] {
					seen[c] = true
					union = append(union, e)
				}
			}
			b.Delete("key_events")
		}
		log := canonical.Encode(keylog.Log(union...))
		r := keylog.VerifyKeyEvents(log)
		if !ok || len(union) == 0 || len(union) > 32 || r.Verdict != keylog.Valid {
			continue
		}
		input := canonical.Encode(root)
		whole, err := v.run(input, v.at, keylog.History{Logs: [][]byte{log}})
		if err != nil {
			t.Fatal(err)
		}
		want := withoutSnapshots(t, whole)
		for _, rep := range r.Identities {
			for cut := int64(0); cut <= *rep.Sequence; cut++ {
				anchor := ""
				var rest []canonical.Value
				for _, e := range union {
					p, _ := e.Get("payload")
					x, isRot := p.Get("identity")
					seq, _ := p.Get("sequence")
					own := (isRot && x.Str == rep.Identity) || (!isRot && keylog.Identity(p) == rep.Identity)
					_, seals := p.Get("seals")
					if own && seq.Int == cut {
						anchor = keylog.EventID(p)
					}
					if !own || seq.Int > cut || seals {
						rest = append(rest, e)
					}
				}
				s, err := keylog.SnapshotKeyEvents(log, rep.Identity, anchor, nil)
				if err != nil || s.Error != nil {
					t.Fatalf("%s: %+v, %v", v.path, s, err)
				}
				got, err := v.run(input, v.at, keylog.History{Logs: [][]byte{canonical.Encode(keylog.Log(rest...))}, Snapshots: [][]byte{s.Snapshot}})
				if err != nil {
					t.Fatalf("%s: %v", v.path, err)
				}
				if !reflect.DeepEqual(withoutSnapshots(t, got), want) {
					t.Errorf("%s: %s summarized up to %d:\n got: %s\nwant: %s", v.path, rep.Identity, cut, got, whole)
				}
				if got != whole {
					snapshots++
				}
				cuts++
			}
		}
	}
	t.Logf("%d cuts, %d with a key snapshot in the result", cuts, snapshots)
	if cuts < 150 || snapshots < 100 {
		t.Errorf("only %d cuts, %d with a key snapshot in the result", cuts, snapshots)
	}
}

// addHistorySeeds adds the vectors of a category that have a supplied key
// history to the corpus of f: the input, the first log and the first key
// snapshot.
func addHistorySeeds(f *testing.F, kind string) {
	f.Helper()
	n := 0
	for _, v := range bundleVectors(f) {
		if v.kind != kind || len(v.hist.Logs)+len(v.hist.Snapshots) == 0 {
			continue
		}
		var log, snapshot []byte
		if len(v.hist.Logs) > 0 {
			log = v.hist.Logs[0]
		}
		if len(v.hist.Snapshots) > 0 {
			snapshot = v.hist.Snapshots[0]
		}
		if len(v.input)+len(log)+len(snapshot) < 64<<10 {
			f.Add(v.input, log, snapshot)
			n++
		}
	}
	if n == 0 {
		f.Fatalf("no %s vector with a supplied key history", kind)
	}
}

// fuzzHistory runs the entry point of a category on one fuzz input, where an
// empty log or key snapshot is not supplied, and checks what holds for each
// of the three: it does not panic and is deterministic; a usage error
// depends on the supplied key history only, and produces no result;
// supplying nothing is the entry point without a history (plain); and INVALID
// does not depend on the verification time. verdict returns the verdict and
// the error of a result, consistent checks its shape. It returns the result
// at the verification time at and the history, and false for a usage error.
func fuzzHistory[R any](t *testing.T, input, log, snapshot []byte, at string,
	run func([]byte, string, keylog.History) (R, error), plain func([]byte, string) (R, error),
	verdict func(R) (string, *string), consistent func(R)) (R, keylog.History, bool) {
	t.Helper()
	var h keylog.History
	if len(log) > 0 {
		h.Logs = [][]byte{log}
	}
	if len(snapshot) > 0 {
		h.Snapshots = [][]byte{snapshot}
	}
	r, err := run(input, at, h)
	_, alone := keylog.CheckHistory(h)
	if (err != nil) != (alone != nil) {
		t.Fatalf("the bundle decides a usage error: %v, %v", err, alone)
	}
	if err != nil {
		var none R
		if !errors.Is(err, ErrInvalidHistory) || !reflect.DeepEqual(r, none) {
			t.Fatalf("usage error %v with %+v", err, r)
		}
		return r, h, false
	}
	consistent(r)
	if again, _ := run(input, at, h); !reflect.DeepEqual(r, again) {
		t.Fatal("non-deterministic result")
	}
	if len(h.Logs)+len(h.Snapshots) == 0 {
		if p, _ := plain(input, at); !reflect.DeepEqual(r, p) {
			t.Fatal("supplying nothing is not the entry point without a history")
		}
	}
	late, _ := run(input, "9999-12-31T23:59:59Z", h)
	consistent(late)
	v, code := verdict(r)
	lv, lcode := verdict(late)
	if (v == Invalid) != (lv == Invalid) || (v == Invalid && *code != *lcode) {
		t.Fatalf("INVALID depends on at: %+v vs %+v", r, late)
	}
	return r, h, true
}

// FuzzVerifyWithHistory checks the properties of fuzzHistory for
// VerifyWithHistory.
func FuzzVerifyWithHistory(f *testing.F) {
	addHistorySeeds(f, "agreement")
	f.Fuzz(func(t *testing.T, bundle, log, snapshot []byte) {
		fuzzHistory(t, bundle, log, snapshot, at, VerifyWithHistory, Verify,
			func(r Result) (string, *string) { return r.Verdict, r.Error }, func(r Result) { checkConsistent(t, r) })
	})
}

// FuzzVerifyNegotiationWithHistory checks the properties of fuzzHistory for
// VerifyNegotiationWithHistory, and that the result of each candidate is
// that of its embedded bundle alone, with the same supplied key history
// (RFC-0005 §9.8).
func FuzzVerifyNegotiationWithHistory(f *testing.F) {
	addHistorySeeds(f, "negotiation")
	f.Fuzz(func(t *testing.T, bundle, log, snapshot []byte) {
		r, h, ok := fuzzHistory(t, bundle, log, snapshot, at, VerifyNegotiationWithHistory, VerifyNegotiation,
			func(r NegotiationResult) (string, *string) { return r.Verdict, r.Error }, func(r NegotiationResult) { checkNegConsistent(t, r) })
		if !ok || len(r.Candidates) == 0 {
			return
		}
		root, err := canonical.Parse(bundle)
		if err != nil {
			t.Fatal(err)
		}
		embedded := map[string][]byte{}
		agreements, _ := root.Get("agreements")
		for _, b := range agreements.Elems {
			a, _ := b.Get("agreement")
			embedded[agreement.VersionID(a)] = canonical.Encode(b)
		}
		for _, c := range r.Candidates {
			b, present := embedded[c.VersionID]
			if present != (c.Result != nil) {
				t.Fatalf("candidate %s: content present %v, result %+v", c.VersionID, present, c.Result)
			}
			if !present {
				continue
			}
			if alone, err := VerifyWithHistory(b, at, h); err != nil || !reflect.DeepEqual(alone, *c.Result) {
				t.Fatalf("candidate %s: alone %+v, %v; embedded %+v", c.VersionID, alone, err, *c.Result)
			}
		}
	})
}

// FuzzVerifyRequestWithHistory checks the properties of fuzzHistory for
// VerifyRequestWithHistory, and that the agreement summary holds the fields
// of the result of the embedded bundle alone, with the same supplied key
// history (RFC-0007 §8.7).
func FuzzVerifyRequestWithHistory(f *testing.F) {
	addHistorySeeds(f, "request")
	const at = "2026-12-10T09:03:00Z"
	f.Fuzz(func(t *testing.T, bundle, log, snapshot []byte) {
		r, h, ok := fuzzHistory(t, bundle, log, snapshot, at, VerifyRequestWithHistory, VerifyRequest,
			func(r RequestResult) (string, *string) { return r.Verdict, r.Error }, func(r RequestResult) { checkRequestConsistent(t, r) })
		if !ok || r.Agreement == nil || r.Agreement.Verdict == nil {
			return
		}
		root, err := canonical.Parse(bundle)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := root.Get("agreement")
		alone, err := VerifyWithHistory(canonical.Encode(b), at, h)
		if want := (AgreementSummary{Verdict: &alone.Verdict, Error: alone.Error, VersionID: alone.VersionID, Window: alone.Window, KeySnapshots: alone.KeySnapshots}); err != nil || !reflect.DeepEqual(*r.Agreement, want) {
			t.Fatalf("summary %+v, alone %+v, %v", *r.Agreement, alone, err)
		}
	})
}
