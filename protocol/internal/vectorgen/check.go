// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/verifier"
)

// checkAgainstVerifier runs the reference verifier over every agreement,
// negotiation, key event log and request vector and returns an error
// listing each vector whose hand-written expected result differs from the
// verifier's result. The expectations are never taken from the verifier; this check
// only makes the generator fail when the two disagree, so that a wrong
// expectation or a verifier bug is found before the vectors are written.
func checkAgainstVerifier(avs []agrVector, nvs []negVector, kvs []keyVector, rvs ...reqVector) error {
	var errs []string
	for _, v := range avs {
		got, err := verifier.VerifyWithHistory(v.bundle, v.at, v.history.input())
		if msg := compareRun(got, err, v.exp, v.usageError); msg != "" {
			errs = append(errs, "agreement "+v.name+": "+msg)
		}
	}
	for _, v := range nvs {
		got, err := verifier.VerifyNegotiationWithHistory(v.bundle, v.at, v.history.input())
		if msg := compareRun(got, err, v.exp, v.usageError); msg != "" {
			errs = append(errs, "negotiation "+v.name+": "+msg)
		}
	}
	for _, v := range kvs {
		got := keylog.VerifyKeyEvents(v.log)
		if msg := compareJSON(got, nil, v.exp); msg != "" {
			errs = append(errs, "keys "+v.name+": "+msg)
		}
	}
	for _, v := range rvs {
		got, err := verifier.VerifyRequestWithHistory(v.bundle, v.at, v.history.input())
		if msg := compareRun(got, err, v.exp, v.usageError); msg != "" {
			errs = append(errs, "request "+v.name+": "+msg)
		}
	}
	if len(errs) > 0 {
		return errors.New("expected results disagree with the verifier:\n" + strings.Join(errs, "\n"))
	}
	return nil
}

// compareRun compares a run of a bundle entry point with its expectation:
// a usage error of the supplied key history (H1–H6), or a result.
func compareRun(got any, err error, want any, usageError bool) string {
	switch {
	case !usageError:
		return compareJSON(got, err, want)
	case errors.Is(err, verifier.ErrInvalidHistory):
		return ""
	case err != nil:
		return "expected a usage error of the key history, got: " + err.Error()
	default:
		return "expected a usage error of the key history, got a result"
	}
}

// checkSnapshotVectors is checkAgainstVerifier for the snapshots/ vectors:
// CheckKeySnapshot (RFC-0002 §8.1), or SnapshotKeyEvents (§8.2) with the
// bytes of the snapshot it makes.
func checkSnapshotVectors(svs []snapVector) error {
	var errs []string
	for _, v := range svs {
		if v.entry == entryCheckSnapshot {
			if msg := compareJSON(keylog.CheckKeySnapshot(v.snapshot), nil, v.check); msg != "" {
				errs = append(errs, "snapshots "+v.name+": "+msg)
			}
			continue
		}
		got, err := keylog.SnapshotKeyEvents(v.log, v.identity, v.anchor, v.base)
		if msg := compareJSON(got, err, v.made); msg != "" {
			errs = append(errs, "snapshots "+v.name+": "+msg)
		} else if !bytes.Equal(got.Snapshot, v.out) {
			errs = append(errs, fmt.Sprintf("snapshots %s: other bytes\n  verifier: %s\n  expected: %s", v.name, got.Snapshot, v.out))
		}
	}
	if len(errs) > 0 {
		return errors.New("expected results disagree with the verifier:\n" + strings.Join(errs, "\n"))
	}
	return nil
}

// compareJSON compares the JSON encodings of a verifier result and a
// hand-written expectation, which use the same member names and order.
func compareJSON(got any, err error, want any) string {
	if err != nil {
		return err.Error()
	}
	gj, err1 := json.Marshal(got)
	wj, err2 := json.Marshal(want)
	if err1 != nil || err2 != nil {
		return "unencodable result"
	}
	if !bytes.Equal(gj, wj) {
		return fmt.Sprintf("\n  verifier: %s\n  expected: %s", gj, wj)
	}
	return ""
}
