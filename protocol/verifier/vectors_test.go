// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/wardedhq/warded/protocol/keylog"
)

const vectorsDir = "../../testvectors"

type vectorDescriptor struct {
	ID               string `json:"id"`
	VerificationTime string `json:"verification_time"`
	Expected         Result `json:"expected"`
	historyDescriptor
}

// historyDescriptor holds the descriptor members of a supplied key history
// (testvectors/README.md, "Supplied key history"). ExpectedUsageError: no
// result is expected (TestHistoryUsageErrors).
type historyDescriptor struct {
	KeyHistory struct {
		Logs      []string `json:"logs"`
		Snapshots []string `json:"snapshots"`
	} `json:"key_history"`
	ExpectedUsageError bool `json:"expected_usage_error"`
}

// history reads the files of the supplied key history from the directory of
// its vector.
func (d historyDescriptor) history(t testing.TB, dir string) keylog.History {
	t.Helper()
	read := func(names []string) [][]byte {
		var out [][]byte
		for _, n := range names {
			b, err := os.ReadFile(filepath.Join(dir, n))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, b)
		}
		return out
	}
	return keylog.History{Logs: read(d.KeyHistory.Logs), Snapshots: read(d.KeyHistory.Snapshots)}
}

// TestAgreementVectors runs the verifier over every agreement vector, with
// the key history it supplies, and requires an exact match of every result
// field.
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
			if d.ExpectedUsageError {
				return // TestHistoryUsageErrors
			}
			bundle, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := VerifyWithHistory(bundle, d.VerificationTime, d.history(t, dir))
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
