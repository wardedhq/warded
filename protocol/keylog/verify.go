// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"errors"

	"github.com/wardedhq/warded/protocol/canonical"
)

// Verdicts of VerifyKeyEvents (RFC-0002 §8), the same strings as RFC-0004.
const (
	Valid         = "VALID"
	Invalid       = "INVALID"
	Indeterminate = "INDETERMINATE"
)

// Result is the result object of VerifyKeyEvents (RFC-0002 §8). Identities
// is nil (null) when the verdict is INVALID.
type Result struct {
	Verdict    string           `json:"verdict"`
	Error      *string          `json:"error"`
	Identities []IdentityReport `json:"identities"`
}

// VerifyKeyEvents verifies a key event log on its own (RFC-0002 §8): P1,
// L1, then K1–K9. It takes no verification time and, like the other entry
// points, is pure.
func VerifyKeyEvents(data []byte) Result {
	ptr := func(s string) *string { return &s }
	// P1. warded-json-v1 checks (RFC-0006 §2.1).
	root, err := canonical.Parse(data)
	if err != nil {
		code := canonical.EJSON
		var ce *canonical.Error
		if errors.As(err, &ce) {
			code = ce.Code
		}
		return Result{Verdict: Invalid, Error: ptr(code)}
	}
	// L1. A key event log.
	elems, ok := checkLog(root)
	if !ok {
		return Result{Verdict: Invalid, Error: ptr(ESchema)}
	}
	// K1–K9.
	st := Check(elems)
	if st.Code != "" {
		return Result{Verdict: Invalid, Error: ptr(st.Code)}
	}
	res := Result{Verdict: Valid, Identities: st.Reports(st.Identities())}
	switch {
	case len(st.Notes) > 0:
		res.Verdict, res.Error = Indeterminate, ptr(st.Notes[0])
	case st.HasGap():
		res.Verdict, res.Error = Indeterminate, ptr(EKELMissing)
	case st.HasFork():
		res.Verdict, res.Error = Indeterminate, ptr(EKELDuplicity)
	}
	return res
}
