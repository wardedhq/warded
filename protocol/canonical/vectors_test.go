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

const vectorsDir = "../../testvectors"

// TestCanonicalVectors canonicalizes every canonical vector and requires
// the exact expected bytes or error code.
func TestCanonicalVectors(t *testing.T) {
	var index struct {
		Canonical []string `json:"canonical"`
	}
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	if len(index.Canonical) == 0 {
		t.Fatal("no canonical vectors")
	}
	for _, path := range index.Canonical {
		t.Run(filepath.Base(path), func(t *testing.T) {
			dir := filepath.Join(vectorsDir, path)
			var d struct {
				ExpectedError *string `json:"expected_error"`
			}
			db, err := os.ReadFile(filepath.Join(dir, "vector.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(db, &d); err != nil {
				t.Fatal(err)
			}
			in, err := os.ReadFile(filepath.Join(dir, "input.json"))
			if err != nil {
				t.Fatal(err)
			}
			out, err := Canonicalize(in)
			if d.ExpectedError != nil {
				var ce *Error
				if !errors.As(err, &ce) {
					t.Fatalf("want %s, got output %q", *d.ExpectedError, out)
				}
				if ce.Code != *d.ExpectedError {
					t.Fatalf("want %s, got %v", *d.ExpectedError, ce)
				}
				if _, err := os.Stat(filepath.Join(dir, "output.json")); err == nil {
					t.Fatal("output.json present for an invalid vector")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error %v", err)
			}
			want, err := os.ReadFile(filepath.Join(dir, "output.json"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, want) {
				t.Fatalf("output mismatch\n got: %q\nwant: %q", out, want)
			}
			// Idempotence on the expected output.
			again, err := Canonicalize(want)
			if err != nil || !bytes.Equal(again, want) {
				t.Fatalf("canonical output is not a fixed point: %q, %v", again, err)
			}
		})
	}
}
