// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const vectorsDir = "../../testvectors"

type vectorDescriptor struct {
	ID               string `json:"id"`
	VerificationTime string `json:"verification_time"`
	Expected         Result `json:"expected"`
}

// TestAgreementVectors runs the verifier over every agreement vector and
// requires an exact match of every result field.
func TestAgreementVectors(t *testing.T) {
	var index struct {
		Agreement []string `json:"agreement"`
	}
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	if len(index.Agreement) == 0 {
		t.Fatal("no agreement vectors")
	}
	for _, path := range index.Agreement {
		t.Run(filepath.Base(path), func(t *testing.T) {
			dir := filepath.Join(vectorsDir, path)
			var d vectorDescriptor
			db, err := os.ReadFile(filepath.Join(dir, "vector.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(db, &d); err != nil {
				t.Fatal(err)
			}
			bundle, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := Verify(bundle, d.VerificationTime)
			if err != nil {
				t.Fatalf("malformed vector: %v", err)
			}
			if !reflect.DeepEqual(got, d.Expected) {
				gj, _ := json.Marshal(got)
				ej, _ := json.Marshal(d.Expected)
				t.Errorf("result mismatch\n got: %s\nwant: %s", gj, ej)
			}
		})
	}
}
