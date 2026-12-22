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
	"github.com/wardedhq/warded/protocol/keylog"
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
	b, _ := json.Marshal(Result{Verdict: Invalid, Error: ptr("E_JSON"), KeyRevocation: "unsupported",
		DependencyCheck: "unsupported", Supersession: "unchecked"})
	want := `{"verdict":"INVALID","error":"E_JSON","agreement_id":null,"version_id":null,"lineage":null,"depends_on":null,"state":null,"missing_consents":null,"window":null,"key_revocation":"unsupported","identities":null,"key_basis":null,"key_freshness":null,"key_snapshots":null,"delegation_revocation":null,"authority":null,"dependency_check":"unsupported","supersession":"unchecked"}`
	if string(b) != want {
		t.Fatalf("got %s", b)
	}
	b, _ = json.Marshal(Dependency{Agreement: "A"})
	if string(b) != `{"agreement":"A"}` {
		t.Fatalf("unpinned dependency %s", b)
	}
	b, _ = json.Marshal(Dependency{Agreement: "A", Version: "V"})
	if string(b) != `{"agreement":"A","version":"V"}` {
		t.Fatalf("pinned dependency %s", b)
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
	if au, ok := m["authority"].([]any); !ok || len(au) != 0 || m["delegation_revocation"] != "none" {
		t.Fatalf("VALID without delegation must carry authority [] and delegation_revocation none (got %s)", b)
	}
	for _, k := range []string{"lineage", "depends_on"} {
		if x, ok := m[k].([]any); !ok || len(x) != 0 {
			t.Fatalf("a VALID version 1 without depends_on must carry %s [] (got %s)", k, b)
		}
	}
	if m["dependency_check"] != "unsupported" || m["supersession"] != "unchecked" {
		t.Fatalf("constant members (got %s)", b)
	}
	// A bundle of did:key actors only: key_revocation "unsupported",
	// identities, key_basis, key_freshness and key_snapshots [] (RFC-0004
	// §9.3).
	for _, k := range []string{"identities", "key_basis", "key_freshness", "key_snapshots"} {
		if x, ok := m[k].([]any); !ok || len(x) != 0 {
			t.Fatalf("a did:key-only VALID result must carry %s [] (got %s)", k, b)
		}
	}
	if m["key_revocation"] != "unsupported" {
		t.Fatalf("key_revocation (got %s)", b)
	}
}

func ptr(s string) *string { return &s }

// checkFreshness enforces the key_freshness rules of RFC-0002 §7.5: one
// entry per witnessed identity of identities, in the same order, with
// witnessed_at set exactly for "fresh".
func checkFreshness(t testing.TB, ids []keylog.IdentityReport, kf []keylog.FreshnessReport) {
	t.Helper()
	pos := map[string]int{}
	for i, r := range ids {
		pos[r.Identity] = i
	}
	last := -1
	for _, e := range kf {
		i, ok := pos[e.Identity]
		if !ok || i <= last {
			t.Fatalf("key_freshness entry %s not in identities order", e.Identity)
		}
		last = i
		switch e.Freshness {
		case "fresh":
			if e.WitnessedAt == nil {
				t.Fatalf("fresh entry without witnessed_at: %+v", e)
			}
		case "stale", "conflict":
			if e.WitnessedAt != nil {
				t.Fatalf("%s entry with witnessed_at: %+v", e.Freshness, e)
			}
		default:
			t.Fatalf("freshness %q", e.Freshness)
		}
	}
}

// checkSnapshots enforces the key_snapshots rules of RFC-0002 §7.5: null
// exactly when identities is null; otherwise distinct snapshot_ids in byte
// order, at most one per report.
func checkSnapshots(t testing.TB, ids []keylog.IdentityReport, ks []string) {
	t.Helper()
	if (ids == nil) != (ks == nil) || len(ks) > len(ids) {
		t.Fatalf("key_snapshots %v with %d reports", ks, len(ids))
	}
	for i, s := range ks {
		if !canonical.IsHashRef(s) || (i > 0 && ks[i-1] >= s) {
			t.Fatalf("key_snapshots %v", ks)
		}
	}
}

// checkConsistent enforces the RFC-0004 §9.3 table.
func checkConsistent(t *testing.T, r Result) {
	t.Helper()
	if r.DependencyCheck != "unsupported" || r.Supersession != "unchecked" {
		t.Fatalf("constant members: %+v", r)
	}
	// key_revocation: "unchecked" or "fresh" only when computed (neither
	// INVALID nor halted, hence with identities set).
	if r.KeyRevocation != KeyRevocationUnsupported &&
		((r.KeyRevocation != KeyRevocationUnchecked && r.KeyRevocation != KeyRevocationFresh) || r.Identities == nil) {
		t.Fatalf("key_revocation: %+v", r)
	}
	// identities, key_basis and key_freshness are null together, exactly
	// when the authority entries are (INVALID or halted).
	if (r.Identities == nil) != (r.KeyBasis == nil) || (r.Identities == nil) != (r.Authority == nil) ||
		(r.Identities == nil) != (r.KeyFreshness == nil) {
		t.Fatalf("identities, key_basis, key_freshness and authority must be null together: %+v", r)
	}
	checkFreshness(t, r.Identities, r.KeyFreshness)
	checkSnapshots(t, r.Identities, r.KeySnapshots)
	for i, rep := range r.Identities {
		if !identity.IsDIDWarded(rep.Identity) || rep.Compromised == nil ||
			(i > 0 && r.Identities[i-1].Identity >= rep.Identity) ||
			((rep.Tip == nil) != (rep.Sequence == nil) || (rep.Tip == nil) != (rep.Terminal == nil)) ||
			(rep.Tip == nil && (rep.Fork != nil || len(rep.Compromised) != 0)) {
			t.Fatalf("identity report inconsistent: %+v", r.Identities)
		}
	}
	for i, kb := range r.KeyBasis {
		if (kb.Basis != "superseded" && kb.Basis != "sealed") || !identity.IsDIDWarded(kb.Actor) {
			t.Fatalf("key_basis inconsistent: %+v", r.KeyBasis)
		}
		if i > 0 {
			p := r.KeyBasis[i-1]
			if p.Actor > kb.Actor || (p.Actor == kb.Actor && (p.Key > kb.Key || (p.Key == kb.Key && p.Basis >= kb.Basis))) {
				t.Fatalf("key_basis not sorted: %+v", r.KeyBasis)
			}
		}
	}
	// agreement_id, lineage and depends_on are set together (A7.5), only
	// after version_id (A6).
	idsSet := r.AgreementID != nil
	if (r.Lineage != nil) != idsSet || (r.DependsOn != nil) != idsSet || (idsSet && r.VersionID == nil) {
		t.Fatalf("identifiers inconsistent: %+v", r)
	}
	if idsSet {
		if len(r.Lineage) == 0 && *r.AgreementID != *r.VersionID {
			t.Fatalf("a version 1 has agreement_id = version_id: %+v", r)
		}
		if len(r.Lineage) > 0 && (*r.AgreementID != r.Lineage[0] || *r.AgreementID == *r.VersionID || len(r.Lineage) > 31) {
			t.Fatalf("an amendment has agreement_id = lineage[0]: %+v", r)
		}
		for _, d := range r.DependsOn {
			if d.Agreement == *r.AgreementID || (d.Version != "" && contains(r.Lineage, d.Version)) {
				t.Fatalf("self-dependency reported: %+v", r)
			}
		}
	}
	if (r.DelegationRevocation == nil) != (r.Authority == nil) {
		t.Fatalf("delegation_revocation and authority must be null together: %+v", r)
	}
	if r.DelegationRevocation != nil {
		dr := *r.DelegationRevocation
		switch {
		case len(r.Authority) == 0 && dr != DelegationNone,
			len(r.Authority) > 0 && dr != DelegationFresh && dr != DelegationUnchecked:
			t.Fatalf("delegation_revocation %q with %d entries", dr, len(r.Authority))
		}
		for _, e := range r.Authority {
			if len(e.Chain) == 0 || len(e.Chain) > 8 || len(e.StatusTimes) != len(e.Chain) || e.Signer == e.Participant {
				t.Fatalf("authority entry inconsistent: %+v", e)
			}
			if r.MissingConsents != nil && contains(r.MissingConsents, e.Participant) {
				t.Fatalf("counted participant listed as missing: %+v", r)
			}
		}
	}
	switch r.Verdict {
	case Valid:
		if r.Error != nil || !idsSet || r.State == nil || *r.State != StateAccepted ||
			r.MissingConsents == nil || len(r.MissingConsents) != 0 || r.Window == nil || r.Authority == nil {
			t.Fatalf("VALID inconsistent: %+v", r)
		}
	case Invalid:
		if r.Error == nil || idsSet || r.VersionID != nil || r.State != nil || r.MissingConsents != nil || r.Window != nil ||
			r.DelegationRevocation != nil || r.Authority != nil {
			t.Fatalf("INVALID inconsistent: %+v", r)
		}
	case Indeterminate:
		if r.Error == nil || r.Window != nil {
			t.Fatalf("INDETERMINATE inconsistent: %+v", r)
		}
		if r.State != nil {
			if !idsSet || r.MissingConsents == nil || (*r.State == StateProposed) != (len(r.MissingConsents) > 0) {
				t.Fatalf("INDETERMINATE state inconsistent: %+v", r)
			}
		} else if r.MissingConsents != nil {
			t.Fatalf("missing_consents without state: %+v", r)
		}
		// A halt is the only note of its run: B1 (nothing set) or A7.1
		// (version_id only). Any other run reached A7.5 and computed the
		// authority entries.
		switch *r.Error {
		case EUnsupportedSpec:
			if r.VersionID != nil || idsSet || r.State != nil || r.Authority != nil {
				t.Fatalf("B1 halt inconsistent: %+v", r)
			}
		case ELineageMissing:
			if r.VersionID == nil || idsSet || r.State != nil || r.Authority != nil {
				t.Fatalf("A7.1 halt inconsistent: %+v", r)
			}
		default:
			if !idsSet || r.Authority == nil {
				t.Fatalf("not halted, but A7.5 results missing: %+v", r)
			}
		}
	default:
		t.Fatalf("verdict %q", r.Verdict)
	}
}

// FuzzVerify checks that Verify never panics, that every result
// satisfies the RFC-0004 §9.3 table, and that INVALID does not depend on
// the verification time.
func FuzzVerify(f *testing.F) {
	agr, cs := build(2)
	f.Add(canonical.Encode(agreement.Bundle(agr, cs...)))
	f.Add(canonical.Encode(agreement.Bundle(agr, cs[0])))
	f.Add([]byte(`{"spec":"warded/0.9"}`))
	f.Add([]byte(`{"spec":"warded/0.7"}`))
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
		// INVALID and its code depend only on the bundle bytes (§8.1).
		r3, _ := Verify(bundle, "9999-12-31T23:59:59Z")
		checkConsistent(t, r3)
		if (r.Verdict == Invalid) != (r3.Verdict == Invalid) || (r.Verdict == Invalid && *r.Error != *r3.Error) {
			t.Fatalf("INVALID depends on at: %+v vs %+v", r, r3)
		}
	})
}
