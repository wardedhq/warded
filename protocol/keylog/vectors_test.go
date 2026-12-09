// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
)

const vectorsDir = "../../testvectors"

type keyVector struct {
	path     string
	log      []byte
	expected json.RawMessage
}

// readKeyVectors loads every keys/ vector listed in index.json.
func readKeyVectors(tb testing.TB) []keyVector {
	tb.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json"))
	if err != nil {
		tb.Fatal(err)
	}
	var index struct{ Keys []string }
	if err := json.Unmarshal(raw, &index); err != nil {
		tb.Fatal(err)
	}
	var vs []keyVector
	for _, p := range index.Keys {
		var d struct {
			Expected json.RawMessage `json:"expected"`
		}
		db, err := os.ReadFile(filepath.Join(vectorsDir, p, "vector.json"))
		if err != nil {
			tb.Fatal(err)
		}
		if err := json.Unmarshal(db, &d); err != nil {
			tb.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(vectorsDir, p, "key-event-log.json"))
		if err != nil {
			tb.Fatal(err)
		}
		vs = append(vs, keyVector{path: p, log: b, expected: d.Expected})
	}
	return vs
}

// TestKeyVectors runs VerifyKeyEvents over every keys/ vector and requires
// the exact expected result, member order included (RFC-0002 §8).
func TestKeyVectors(t *testing.T) {
	vs := readKeyVectors(t)
	if len(vs) == 0 {
		t.Fatal("no keys vectors")
	}
	for _, v := range vs {
		got, err := json.Marshal(VerifyKeyEvents(v.log))
		if err != nil {
			t.Fatal(err)
		}
		var want bytes.Buffer
		if err := json.Compact(&want, v.expected); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Errorf("%s:\n got: %s\nwant: %s", v.path, got, want.Bytes())
		}
	}
}

// TestKeyVectorPermutations shuffles key_events of every vector that is
// not INVALID and requires the same result: K8 and the derived state do
// not depend on the order of the array (RFC-0002 §6.3, §7), and notes are
// ordered by step. (An INVALID code may depend on the order: K1–K7 and K9
// report the first failing element in array order.)
func TestKeyVectorPermutations(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, v := range readKeyVectors(t) {
		want := VerifyKeyEvents(v.log)
		if want.Verdict == Invalid {
			continue
		}
		root, err := canonical.Parse(v.log)
		if err != nil {
			t.Fatalf("%s: %v", v.path, err)
		}
		for i := 0; i < 5; i++ {
			c := root.Clone()
			for j := range c.Members {
				if c.Members[j].Name == "key_events" {
					el := c.Members[j].Value.Elems
					rng.Shuffle(len(el), func(a, b int) { el[a], el[b] = el[b], el[a] })
				}
			}
			if got := VerifyKeyEvents(canonical.Encode(c)); !reflect.DeepEqual(got, want) {
				gj, _ := json.Marshal(got)
				t.Fatalf("%s: permutation changed the result: %s", v.path, gj)
			}
		}
	}
}
