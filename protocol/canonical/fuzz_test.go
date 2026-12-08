// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package canonical

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

var knownCodes = map[string]bool{ESize: true, EUTF8: true, EJSON: true, EString: true, ENumber: true, EDuplicateKey: true, EDepth: true}

// FuzzCanonicalize checks that Canonicalize never panics, that every
// rejection carries a known code, and that canonical output re-parses and
// is a fixed point.
func FuzzCanonicalize(f *testing.F) {
	for _, s := range []string{`{}`, `[1,"a",{"b":null}]`, `{"a":1,"a":2}`, "[\"\\ud800\"]", `[1.0`, "{\"\\u00e9\":1,\"e\\u0301\":2}"} {
		f.Add([]byte(s))
	}
	if raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json")); err == nil {
		var index struct{ Canonical []string }
		if json.Unmarshal(raw, &index) == nil {
			for _, p := range index.Canonical {
				if in, err := os.ReadFile(filepath.Join(vectorsDir, p, "input.json")); err == nil && len(in) < 4096 {
					f.Add(in)
				}
			}
		}
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out, err := Canonicalize(in)
		if err != nil {
			var ce *Error
			if !errors.As(err, &ce) || !knownCodes[ce.Code] {
				t.Fatalf("unexpected error %v", err)
			}
			if ce.Offset > len(in) {
				t.Fatalf("offset %d beyond input length %d", ce.Offset, len(in))
			}
			return
		}
		again, err := Canonicalize(out)
		if err != nil {
			t.Fatalf("canonical output does not re-parse: %v (%q)", err, out)
		}
		if !bytes.Equal(again, out) {
			t.Fatalf("not idempotent: %q -> %q", out, again)
		}
	})
}
