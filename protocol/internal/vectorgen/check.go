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
		got, err := verifier.Verify(v.bundle, v.at)
		if msg := compareJSON(got, err, v.exp); msg != "" {
			errs = append(errs, "agreement "+v.name+": "+msg)
		}
	}
	for _, v := range nvs {
		got, err := verifier.VerifyNegotiation(v.bundle, v.at)
		if msg := compareJSON(got, err, v.exp); msg != "" {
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
		got, err := verifier.VerifyRequest(v.bundle, v.at)
		if msg := compareJSON(got, err, v.exp); msg != "" {
			errs = append(errs, "request "+v.name+": "+msg)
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
