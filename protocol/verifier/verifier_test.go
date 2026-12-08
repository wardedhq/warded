// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

const at = "2026-12-08T12:00:00Z"

func key(name string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("verifier test key: " + name))
	return ed25519.NewKeyFromSeed(s[:])
}

func didOf(sk ed25519.PrivateKey) string {
	return identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey))
}

// build makes an agreement with n participants p0..p(n-1) and returns it
// with all their consents.
func build(n int) (canonical.Value, []canonical.Value) {
	a := agreement.Agreement{Version: 1, Nonce: make([]byte, 16), CreatedAt: "2026-12-08T10:00:00Z", Title: "t", ConsentRule: agreement.RuleUnanimous}
	var keys []ed25519.PrivateKey
	for i := 0; i < n; i++ {
		sk := key(fmt.Sprint("p", i))
		keys = append(keys, sk)
		a.Participants = append(a.Participants, agreement.Participant{Actor: didOf(sk), Role: "member"})
	}
	v := a.Value()
	var cs []canonical.Value
	for _, sk := range keys {
		cs = append(cs, agreement.Sign(agreement.NewConsent(v, didOf(sk), "member", "2026-12-08T10:05:00Z").Value(), sk))
	}
	return v, cs
}

func mustVerify(t *testing.T, b canonical.Value) Result {
	t.Helper()
	r, err := Verify(canonical.Encode(b), at)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestVerifyMaximumSizes(t *testing.T) {
	agr, cs := build(32)
	r := mustVerify(t, agreement.Bundle(agr, cs...))
	if r.Verdict != Valid || len(r.MissingConsents) != 0 || *r.Window != WithinValidity {
		t.Fatalf("32 participants: %+v", r)
	}
	agr33, cs33 := build(33)
	if r := mustVerify(t, agreement.Bundle(agr33, cs33[:2]...)); r.Verdict != Invalid || *r.Error != ESchema {
		t.Fatalf("33 participants: %+v", r)
	}
}

func TestVerifyMissingAndOrder(t *testing.T) {
	agr, cs := build(3)
	r := mustVerify(t, agreement.Bundle(agr, cs[2], cs[0]))
	if r.Verdict != Indeterminate || *r.Error != EConsentMissing || *r.State != StateProposed || r.Window != nil {
		t.Fatalf("%+v", r)
	}
	ps, _ := agr.Get("participants")
	want, _ := ps.Elems[1].Get("actor")
	if len(r.MissingConsents) != 1 || r.MissingConsents[0] != want.Str {
		t.Fatalf("missing %v", r.MissingConsents)
	}
	if *r.AgreementID != agreement.VersionID(agr) || *r.VersionID != *r.AgreementID {
		t.Fatal("identifiers")
	}
}

func TestVerifyInvalidTime(t *testing.T) {
	agr, cs := build(2)
	b := canonical.Encode(agreement.Bundle(agr, cs...))
	for _, bad := range []string{"", "now", "2026-12-08T12:00:00", "2026-12-08T12:00:00Z\n", "2026-02-30T00:00:00Z", "2026-12-08T12:00:00+00:00"} {
		r, err := Verify(b, bad)
		if !errors.Is(err, ErrInvalidTime) {
			t.Errorf("%q: want ErrInvalidTime, got %v", bad, err)
		}
		if r.Verdict != "" {
			t.Errorf("%q: a result was produced", bad)
		}
	}
	// The time check does not depend on the bundle.
	if _, err := Verify([]byte("garbage"), "x"); !errors.Is(err, ErrInvalidTime) {
		t.Fatal("invalid time must win over an invalid bundle")
	}
}

func TestResultJSON(t *testing.T) {
	b, _ := json.Marshal(Result{Verdict: Invalid, Error: ptr("E_JSON"), Revocation: "none"})
	want := `{"verdict":"INVALID","error":"E_JSON","agreement_id":null,"version_id":null,"state":null,"missing_consents":null,"window":null,"revocation":"none"}`
	if string(b) != want {
		t.Fatalf("got %s", b)
	}
	agr, cs := build(2)
	b, _ = json.Marshal(mustVerify(t, agreement.Bundle(agr, cs...)))
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if mc, ok := m["missing_consents"].([]any); !ok || len(mc) != 0 {
		t.Fatalf("VALID must carry missing_consents [] (got %s)", b)
	}
}

func ptr(s string) *string { return &s }

// checkConsistent enforces the RFC-0004 §9.3 table.
func checkConsistent(t *testing.T, r Result) {
	t.Helper()
	if r.Revocation != "none" {
		t.Fatalf("revocation %q", r.Revocation)
	}
	idsSet := r.AgreementID != nil && r.VersionID != nil
	if (r.AgreementID == nil) != (r.VersionID == nil) || (idsSet && *r.AgreementID != *r.VersionID) {
		t.Fatalf("identifiers inconsistent: %+v", r)
	}
	switch r.Verdict {
	case Valid:
		if r.Error != nil || !idsSet || r.State == nil || *r.State != StateAccepted ||
			r.MissingConsents == nil || len(r.MissingConsents) != 0 || r.Window == nil {
			t.Fatalf("VALID inconsistent: %+v", r)
		}
	case Invalid:
		if r.Error == nil || idsSet || r.State != nil || r.MissingConsents != nil || r.Window != nil {
			t.Fatalf("INVALID inconsistent: %+v", r)
		}
	case Indeterminate:
		if r.Error == nil || r.Window != nil {
			t.Fatalf("INDETERMINATE inconsistent: %+v", r)
		}
		if r.State != nil {
			if *r.State != StateProposed || len(r.MissingConsents) == 0 || !idsSet {
				t.Fatalf("INDETERMINATE state inconsistent: %+v", r)
			}
		} else if r.MissingConsents != nil {
			t.Fatalf("missing_consents without state: %+v", r)
		}
	default:
		t.Fatalf("verdict %q", r.Verdict)
	}
}

// FuzzVerify checks that Verify never panics and that every result
// satisfies the RFC-0004 §9.3 table.
func FuzzVerify(f *testing.F) {
	agr, cs := build(2)
	f.Add(canonical.Encode(agreement.Bundle(agr, cs...)))
	f.Add(canonical.Encode(agreement.Bundle(agr, cs[0])))
	f.Add([]byte(`{"spec":"warded/0.2"}`))
	f.Add([]byte(`[]`))
	if raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json")); err == nil {
		var index struct{ Agreement []string }
		if json.Unmarshal(raw, &index) == nil {
			for _, p := range index.Agreement {
				if b, err := os.ReadFile(filepath.Join(vectorsDir, p, "bundle.json")); err == nil && len(b) < 64<<10 {
					f.Add(b)
				}
			}
		}
	}
	f.Fuzz(func(t *testing.T, bundle []byte) {
		r, err := Verify(bundle, at)
		if err != nil {
			t.Fatalf("unexpected error %v", err)
		}
		checkConsistent(t, r)
		r2, _ := Verify(bundle, at)
		j1, _ := json.Marshal(r)
		j2, _ := json.Marshal(r2)
		if string(j1) != string(j2) {
			t.Fatal("non-deterministic result")
		}
	})
}
