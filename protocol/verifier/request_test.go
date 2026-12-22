// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// reqVector is one request/ vector of testvectors.
type reqVector struct {
	id     string
	bundle []byte
	at     string
	exp    RequestResult
	raw    json.RawMessage // the expected result as written
	hist   keylog.History  // the supplied key history
}

// verify runs VerifyRequest on a bundle with the key history of v.
func (v reqVector) verify(bundle []byte, at string) (RequestResult, error) {
	return VerifyRequestWithHistory(bundle, at, v.hist)
}

// requestVectors loads every request/ vector that expects a result
// (TestHistoryUsageErrors runs the others).
func requestVectors(t testing.TB) []reqVector {
	t.Helper()
	var index struct {
		Request []string `json:"request"`
	}
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	if len(index.Request) == 0 {
		t.Fatal("no request vectors")
	}
	var out []reqVector
	for _, p := range index.Request {
		dir := filepath.Join(vectorsDir, p)
		var d struct {
			VerificationTime string          `json:"verification_time"`
			Expected         json.RawMessage `json:"expected"`
			historyDescriptor
		}
		db, err := os.ReadFile(filepath.Join(dir, "vector.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(db, &d); err != nil {
			t.Fatal(err)
		}
		if d.ExpectedUsageError {
			continue
		}
		v := reqVector{id: filepath.Base(p), at: d.VerificationTime, raw: d.Expected, hist: d.history(t, dir)}
		if err := json.Unmarshal(d.Expected, &v.exp); err != nil {
			t.Fatal(err)
		}
		if v.bundle, err = os.ReadFile(filepath.Join(dir, "request-bundle.json")); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

// TestRequestVectors runs VerifyRequest over every request vector and
// requires an exact match of every result field, and of the JSON bytes.
func TestRequestVectors(t *testing.T) {
	for _, v := range requestVectors(t) {
		t.Run(v.id, func(t *testing.T) {
			got, err := v.verify(v.bundle, v.at)
			if err != nil {
				t.Fatalf("malformed vector: %v", err)
			}
			checkRequestConsistent(t, got)
			gj, _ := json.Marshal(got)
			var want bytes.Buffer
			if err := json.Compact(&want, v.raw); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, v.exp) || !bytes.Equal(gj, want.Bytes()) {
				t.Errorf("result mismatch\n got: %s\nwant: %s", gj, want.Bytes())
			}
		})
	}
}

func TestVerifyRequestInvalidTime(t *testing.T) {
	for _, at := range []string{"", "2026-12-10T09:03:00+01:00", "2026-12-10 09:03:00Z", "2026-02-30T00:00:00Z"} {
		if _, err := VerifyRequest([]byte(`{}`), at); !errors.Is(err, ErrInvalidTime) {
			t.Errorf("%q: %v", at, err)
		}
	}
}

// TestRequestResultJSON checks the key order of RFC-0007 §9.2 and the
// population of an INVALID result.
func TestRequestResultJSON(t *testing.T) {
	r, err := VerifyRequest([]byte(`[]`), "2026-12-10T09:03:00Z")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(r)
	const want = `{"verdict":"INVALID","error":"E_SCHEMA","request_id":null,"owner":null,"agent":null,"server":null,"action":null,"resource":null,"resources":null,"args":null,"authority":null,"delegation_revocation":null,"key_revocation":"unsupported","identities":null,"key_basis":null,"key_freshness":null,"key_snapshots":null,"agreement":null}`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// A halt has the same shape.
	r, _ = VerifyRequest([]byte(`{"spec":"warded/0.9","anything":[1,2]}`), "2026-12-10T09:03:00Z")
	got, _ = json.Marshal(r)
	if string(got) != strings.Replace(strings.Replace(want, "INVALID", "INDETERMINATE", 1), "E_SCHEMA", "E_UNSUPPORTED_SPEC", 1) {
		t.Errorf("halt: %s", got)
	}
}

// TestRequestInvalidIndependentOfTime checks RFC-0007 §8.1: whether the
// verdict is INVALID, and which INVALID code, depend only on the bytes.
func TestRequestInvalidIndependentOfTime(t *testing.T) {
	times := []string{"1970-01-01T00:00:00Z", "2026-12-10T08:59:00Z", "2026-12-10T09:30:00Z", "2026-12-11T00:00:00Z", "9999-12-31T23:59:59Z"}
	for _, v := range requestVectors(t) {
		for _, at := range times {
			r, err := v.verify(v.bundle, at)
			if err != nil {
				t.Fatal(err)
			}
			checkRequestConsistent(t, r)
			if (r.Verdict == Invalid) != (v.exp.Verdict == Invalid) || (r.Verdict == Invalid && *r.Error != *v.exp.Error) {
				t.Errorf("%s at %s: %s %v, at %s: %s %v", v.id, at, r.Verdict, deref(r.Error), v.at, v.exp.Verdict, deref(v.exp.Error))
			}
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return "null"
	}
	return *s
}

// TestRequestPermutations checks RFC-0007 §5.1 on every VALID vector: the
// order of delegations, revocations, key_events and witness_checkpoints
// changes nothing, nor does the formatting of the bytes.
func TestRequestPermutations(t *testing.T) {
	n := 0
	for _, v := range requestVectors(t) {
		if v.exp.Verdict != Valid {
			continue
		}
		b, err := canonical.Parse(v.bundle)
		if err != nil {
			t.Fatal(err)
		}
		changed := false
		for _, m := range []string{"delegations", "revocations", "key_events", "witness_checkpoints"} {
			if a, ok := b.Get(m); ok && len(a.Elems) > 1 {
				rev := make([]canonical.Value, len(a.Elems))
				for i, e := range a.Elems {
					rev[len(a.Elems)-1-i] = e
				}
				b.Set(m, canonical.Array(rev...))
				changed = true
			}
		}
		r, err := v.verify(canonical.Encode(b), v.at)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r, v.exp) {
			t.Errorf("%s: permuted result differs", v.id)
		}
		if changed {
			n++
		}
	}
	if n < 5 {
		t.Errorf("only %d VALID vectors permuted", n)
	}
}

// TestRequestArgsDisclosure checks RFC-0007 §11.8: removing the disclosed
// arguments object from a bundle changes only args, to "undisclosed".
func TestRequestArgsDisclosure(t *testing.T) {
	n := 0
	for _, v := range requestVectors(t) {
		if v.exp.Args == nil || *v.exp.Args != ArgsVerified {
			continue
		}
		b, err := canonical.Parse(v.bundle)
		if err != nil {
			t.Fatal(err)
		}
		b.Delete("args")
		r, err := v.verify(canonical.Encode(b), v.at)
		if err != nil {
			t.Fatal(err)
		}
		want := v.exp
		u := ArgsUndisclosed
		want.Args = &u
		if !reflect.DeepEqual(r, want) {
			gj, _ := json.Marshal(r)
			t.Errorf("%s: without args\n got: %s", v.id, gj)
		}
		n++
	}
	if n < 50 {
		t.Errorf("only %d vectors with disclosed arguments", n)
	}
}

// TestRequestAgreementStandalone checks RFC-0007 §8.7 step 2: every
// agreement summary equals the corresponding fields of the standalone
// RFC-0004 result of the embedded bundle, verified at the same time with
// the same supplied key history.
func TestRequestAgreementStandalone(t *testing.T) {
	n := 0
	for _, v := range requestVectors(t) {
		if v.exp.Agreement == nil || v.exp.Agreement.Verdict == nil {
			continue
		}
		b, err := canonical.Parse(v.bundle)
		if err != nil {
			t.Fatal(err)
		}
		emb, _ := b.Get("agreement")
		r, err := VerifyWithHistory(canonical.Encode(emb), v.at, v.hist)
		if err != nil {
			t.Fatal(err)
		}
		want := AgreementSummary{Verdict: &r.Verdict, Error: r.Error, VersionID: r.VersionID, Window: r.Window, KeySnapshots: r.KeySnapshots}
		if !reflect.DeepEqual(*v.exp.Agreement, want) {
			t.Errorf("%s: summary differs from the standalone result", v.id)
		}
		n++
	}
	if n < 8 {
		t.Errorf("only %d summaries", n)
	}
}

// checkRequestConsistent checks the population rules of RFC-0007 §9.2.
func checkRequestConsistent(t testing.TB, r RequestResult) {
	t.Helper()
	fail := func(what string) {
		j, _ := json.Marshal(r)
		t.Fatalf("%s: %s", what, j)
	}
	halted := r.Verdict == Indeterminate && r.Error != nil && *r.Error == EUnsupportedSpec
	switch {
	case r.Verdict == Invalid || halted:
		if r.Error == nil || !reflect.DeepEqual(r, RequestResult{Verdict: r.Verdict, Error: r.Error, KeyRevocation: KeyRevocationUnsupported}) {
			fail("INVALID or halted, a field set")
		}
		return
	case r.Verdict == Valid:
		if r.Error != nil || r.Owner == nil || r.Authority == nil {
			fail("VALID shape")
		}
	case r.Verdict == Indeterminate:
		if r.Error == nil {
			fail("INDETERMINATE without a code")
		}
	default:
		fail("verdict")
	}
	if r.RequestID == nil || r.Agent == nil || r.Server == nil || r.Action == nil || r.Args == nil || r.Identities == nil ||
		r.KeyBasis == nil || r.KeyFreshness == nil {
		fail("request fields, identities, key_basis or key_freshness null")
	}
	checkSnapshots(t, r.Identities, r.KeySnapshots)
	checkFreshness(t, r.Identities, r.KeyFreshness)
	if r.Owner == nil && (r.Resources != nil || r.Authority != nil || r.DelegationRevocation != nil || r.Agreement != nil) {
		fail("chain not resolved, but chain fields set")
	}
	if (r.Owner == nil) != (r.Resources == nil) || (r.Authority == nil) != (r.DelegationRevocation == nil) {
		fail("owner/resources or authority/delegation_revocation not set together")
	}
	if r.Authority != nil && (len(r.Authority.Chain) == 0 || len(r.Authority.Chain) != len(r.Authority.StatusTimes)) {
		fail("authority shape")
	}
	warded := r.Owner != nil && strings.HasPrefix(*r.Owner, "did:warded:")
	if (r.KeyRevocation == KeyRevocationUnchecked || r.KeyRevocation == KeyRevocationFresh) != (r.Authority != nil && warded) {
		fail("key_revocation")
	}
	if r.KeyRevocation == KeyRevocationFresh {
		found := false
		for _, e := range r.KeyFreshness {
			found = found || (e.Identity == *r.Owner && e.Freshness == "fresh")
		}
		if !found {
			fail("key_revocation fresh, owner not fresh in key_freshness")
		}
	}
}

// FuzzVerifyRequest checks that VerifyRequest never panics, is
// deterministic, satisfies the §9.2 table, and that INVALID does not
// depend on the verification time.
func FuzzVerifyRequest(f *testing.F) {
	f.Add([]byte(`{"spec":"warded/0.9"}`))
	f.Add([]byte(`{"type":"warded.request-bundle","spec":"warded/0.8","request":{},"delegations":[]}`))
	f.Add([]byte(`[]`))
	for _, v := range requestVectors(f) {
		if len(v.bundle) < 64<<10 {
			f.Add(v.bundle)
		}
	}
	const at = "2026-12-10T09:03:00Z"
	f.Fuzz(func(t *testing.T, bundle []byte) {
		r, err := VerifyRequest(bundle, at)
		if err != nil {
			t.Fatalf("unexpected error %v", err)
		}
		checkRequestConsistent(t, r)
		r2, _ := VerifyRequest(bundle, at)
		if !reflect.DeepEqual(r, r2) {
			t.Fatal("non-deterministic result")
		}
		r3, _ := VerifyRequest(bundle, "9999-12-31T23:59:59Z")
		checkRequestConsistent(t, r3)
		if (r.Verdict == Invalid) != (r3.Verdict == Invalid) || (r.Verdict == Invalid && *r.Error != *r3.Error) {
			t.Fatalf("INVALID depends on at: %+v vs %+v", r, r3)
		}
	})
}

// ----------------------------------------------------------------------
// CheckLink (experimental, ADR-0010 MD2)
// ----------------------------------------------------------------------

// elements returns the canonical bytes of each element of a bundle's
// array member.
func elements(t testing.TB, b canonical.Value, member string) [][]byte {
	t.Helper()
	a, ok := b.Get(member)
	if !ok {
		return nil
	}
	out := make([][]byte, 0, len(a.Elems))
	for _, e := range a.Elems {
		out = append(out, canonical.Encode(e))
	}
	return out
}

// TestCheckLinkDifferentialRequest compares CheckLink on the one link of
// a request bundle, with the bundle's statuses and key events, with
// VerifyRequest on the bundle: a VALID request means a VALID link with
// the same delegation_revocation, status time, key_revocation,
// identities and key_basis; an INVALID link means an INVALID request; a
// counted chain means a counted link. A bundle that halts at QB1 is
// skipped: nothing in it is read (a whole warded/0.7 bundle carries a
// warded/0.7 delegation, an INVALID link under warded/0.8).
func TestCheckLinkDifferentialRequest(t *testing.T) {
	valid := 0
	for _, v := range requestVectors(t) {
		b, err := canonical.Parse(v.bundle)
		if err != nil || b.Kind != canonical.KindObject {
			continue
		}
		if v.exp.Error != nil && *v.exp.Error == "E_UNSUPPORTED_SPEC" {
			continue
		}
		dels := elements(t, b, "delegations")
		if len(dels) != 1 {
			continue
		}
		sts, kes, cps := elements(t, b, "revocations"), elements(t, b, "key_events"), elements(t, b, "witness_checkpoints")
		if len(sts) > 32 || len(kes) > 256 || len(cps) > 256 {
			continue
		}
		l, err := CheckLinkWith(dels[0], sts, kes, LinkInputs{Checkpoints: cps, History: v.hist}, v.at)
		if err != nil {
			t.Fatal(err)
		}
		checkLinkConsistent(t, l)
		r := v.exp
		if l.Verdict == Invalid && r.Verdict != Invalid {
			t.Errorf("%s: link INVALID %s, request %s", v.id, *l.Error, r.Verdict)
		}
		if r.Authority != nil {
			if l.DelegationRevocation == nil || *l.DelegationRevocation != *r.DelegationRevocation ||
				!reflect.DeepEqual(l.StatusTime, r.Authority.StatusTimes[0]) || l.KeyRevocation != r.KeyRevocation ||
				*l.DelegationID != r.Authority.Chain[0] || *l.Issuer != *r.Owner || *l.Kind != KindResource {
				lj, _ := json.Marshal(l)
				t.Errorf("%s: counted chain, link %s", v.id, lj)
			}
		}
		if r.Verdict == Valid {
			if l.Verdict != Valid || !reflect.DeepEqual(l.Identities, r.Identities) || !reflect.DeepEqual(l.KeyBasis, r.KeyBasis) ||
				!reflect.DeepEqual(l.KeySnapshots, r.KeySnapshots) {
				lj, _ := json.Marshal(l)
				t.Errorf("%s: VALID request, link %s", v.id, lj)
			}
			valid++
		}
	}
	if valid < 20 {
		t.Errorf("only %d VALID one-link requests compared", valid)
	}
}

// TestCheckLinkDifferentialConsent compares CheckLink on the one
// delegation of an agreement bundle whose result has one authority entry
// with Verify: a consent link, counted with the same status time and
// delegation_revocation.
func TestCheckLinkDifferentialConsent(t *testing.T) {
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
	n := 0
	for _, p := range index.Agreement {
		dir := filepath.Join(vectorsDir, p)
		var d vectorDescriptor
		db, _ := os.ReadFile(filepath.Join(dir, "vector.json"))
		if json.Unmarshal(db, &d) != nil || d.Expected.Verdict != Valid || len(d.Expected.Authority) != 1 || len(d.Expected.Authority[0].Chain) != 1 {
			continue
		}
		bundle, _ := os.ReadFile(filepath.Join(dir, "bundle.json"))
		b, err := canonical.Parse(bundle)
		if err != nil {
			t.Fatal(err)
		}
		dels := elements(t, b, "delegations")
		sts, kes, cps := elements(t, b, "revocations"), elements(t, b, "key_events"), elements(t, b, "witness_checkpoints")
		if len(dels) != 1 || len(sts) > 32 || len(kes) > 256 || len(cps) > 256 {
			continue
		}
		l, err := CheckLinkWith(dels[0], sts, kes, LinkInputs{Checkpoints: cps, History: d.history(t, dir)}, d.VerificationTime)
		if err != nil {
			t.Fatal(err)
		}
		checkLinkConsistent(t, l)
		e := d.Expected.Authority[0]
		if l.Verdict != Valid || *l.Kind != KindConsent || *l.DelegationID != e.Chain[0] ||
			!reflect.DeepEqual(l.StatusTime, e.StatusTimes[0]) || *l.DelegationRevocation != *d.Expected.DelegationRevocation {
			lj, _ := json.Marshal(l)
			t.Errorf("%s: link %s", p, lj)
		}
		n++
	}
	if n < 10 {
		t.Errorf("only %d consent links compared", n)
	}
}

// TestCheckLink covers the outcomes of CheckLink on the baseline resource
// link of the request vectors.
func TestCheckLink(t *testing.T) {
	var base reqVector
	for _, v := range requestVectors(t) {
		if strings.HasSuffix(v.id, "-valid-send") {
			base = v
		}
	}
	b, err := canonical.Parse(base.bundle)
	if err != nil {
		t.Fatal(err)
	}
	link, sts := elements(t, b, "delegations")[0], elements(t, b, "revocations")
	code := func(l LinkResult) string {
		if l.Error == nil {
			return l.Verdict
		}
		return l.Verdict + " " + *l.Error
	}
	run := func(link []byte, sts, kes [][]byte, at string) LinkResult {
		t.Helper()
		l, err := CheckLink(link, sts, kes, at)
		if err != nil {
			t.Fatal(err)
		}
		checkLinkConsistent(t, l)
		return l
	}
	l := run(link, sts, nil, base.at)
	if code(l) != Valid || *l.Kind != KindResource || *l.StatusTime != "2026-12-10T09:00:00Z" || *l.DelegationRevocation != DelegationFresh ||
		*l.Issuer != *base.exp.Owner || *l.Audience != *base.exp.Agent || l.KeyRevocation != KeyRevocationUnsupported {
		lj, _ := json.Marshal(l)
		t.Fatalf("baseline: %s", lj)
	}
	for _, c := range []struct {
		name string
		link []byte
		sts  [][]byte
		kes  [][]byte
		at   string
		want string
	}{
		{"no status", link, nil, nil, base.at, "INDETERMINATE E_REVOCATION_STALE"},
		{"fresh at the last second", link, sts, nil, "2026-12-10T09:59:59Z", Valid},
		{"expired", link, sts, nil, "2026-12-10T10:00:00Z", "INDETERMINATE E_AUTHORITY_EXPIRED"},
		{"not yet valid", link, sts, nil, "2026-12-10T08:59:59Z", "INDETERMINATE E_AUTHORITY_NOT_YET_VALID"},
		{"P1 link", []byte(`{"a":1e3}`), sts, nil, base.at, "INVALID E_NUMBER"},
		{"P1 status", link, [][]byte{[]byte(`[1,]`)}, nil, base.at, "INVALID E_JSON"},
		{"P1 key event", link, sts, [][]byte{[]byte(`{"a":1,"a":2}`)}, base.at, "INVALID E_DUPLICATE_KEY"},
		{"schema link", []byte(`{}`), sts, nil, base.at, "INVALID E_SCHEMA"},
		{"status twice", link, [][]byte{sts[0], sts[0]}, nil, base.at, "INVALID E_DUPLICATE_REVOCATION"},
		{"33 statuses", link, make([][]byte, 33), nil, base.at, "INVALID E_SCHEMA"},
		{"257 key events", link, sts, make([][]byte, 257), base.at, "INVALID E_SCHEMA"},
	} {
		if got := code(run(c.link, c.sts, c.kes, c.at)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// A revoking status of the issuer: E_REVOKED, at any time.
	for _, v := range requestVectors(t) {
		if !strings.HasSuffix(v.id, "-revoked-retroactive") {
			continue
		}
		rb, _ := canonical.Parse(v.bundle)
		for _, at := range []string{v.at, "1970-01-01T00:00:00Z"} {
			if got := code(run(elements(t, rb, "delegations")[0], elements(t, rb, "revocations"), nil, at)); got != "INVALID E_REVOKED" {
				t.Errorf("revoked at %s: %s", at, got)
			}
		}
	}
	if _, err := CheckLink(link, sts, nil, "2026-12-10"); !errors.Is(err, ErrInvalidTime) {
		t.Errorf("invalid at: %v", err)
	}
}

// checkLinkConsistent checks the shape documented on LinkResult.
func checkLinkConsistent(t testing.TB, l LinkResult) {
	t.Helper()
	fail := func(what string) {
		j, _ := json.Marshal(l)
		t.Fatalf("%s: %s", what, j)
	}
	if l.Verdict == Invalid {
		if l.Error == nil || !reflect.DeepEqual(l, LinkResult{Verdict: Invalid, Error: l.Error, KeyRevocation: KeyRevocationUnsupported}) {
			fail("INVALID shape")
		}
		return
	}
	if (l.Verdict == Valid) != (l.Error == nil) || (l.Verdict != Valid && l.Verdict != Indeterminate) {
		fail("verdict")
	}
	if l.DelegationID == nil || l.Issuer == nil || l.Audience == nil || l.Kind == nil || l.Identities == nil ||
		l.KeyBasis == nil || l.KeyFreshness == nil {
		fail("link fields")
	}
	checkSnapshots(t, l.Identities, l.KeySnapshots)
	checkFreshness(t, l.Identities, l.KeyFreshness)
	if l.Verdict == Valid && l.DelegationRevocation == nil {
		fail("VALID but not counted")
	}
	if l.DelegationRevocation == nil && (l.StatusTime != nil || l.KeyRevocation != KeyRevocationUnsupported) {
		fail("not counted, but counted fields set")
	}
	if l.DelegationRevocation != nil && (*l.DelegationRevocation == DelegationUnchecked) != (l.StatusTime == nil) {
		fail("status_time and delegation_revocation")
	}
}

// FuzzCheckLink checks that CheckLink never panics, is deterministic,
// satisfies its documented shape, and that INVALID does not depend on the
// verification time. The third input holds the key events (see
// splitKeyEvents), so that mutations reach K1–K9 and the judgements of
// D9 and S8; the seeds carry the key events of every request vector,
// among them those of the did:warded owners.
func FuzzCheckLink(f *testing.F) {
	seeded := 0
	for _, v := range requestVectors(f) {
		b, err := canonical.Parse(v.bundle)
		if err != nil || b.Kind != canonical.KindObject {
			continue
		}
		dels, sts := elements(f, b, "delegations"), elements(f, b, "revocations")
		if len(dels) == 0 {
			continue
		}
		st := []byte(`[]`)
		if len(sts) > 0 {
			st = sts[0]
		}
		kes := []byte(`[]`)
		if a, ok := b.Get("key_events"); ok {
			kes = canonical.Encode(a)
			if len(a.Elems) > 0 && bytes.Contains(dels[0], []byte(`"issuer":"did:warded:`)) {
				seeded++
			}
		}
		f.Add(dels[0], st, kes)
	}
	if seeded == 0 {
		f.Fatal("no seed with a did:warded issuer and key events")
	}
	f.Add([]byte(`{}`), []byte(`{}`), []byte(`[]`))
	const at = "2026-12-10T09:03:00Z"
	f.Fuzz(func(t *testing.T, link, status, kes []byte) {
		keyEvents := splitKeyEvents(kes)
		check := func(at string) LinkResult {
			r, err := CheckLink(link, [][]byte{status}, keyEvents, at)
			if err != nil {
				t.Fatalf("unexpected error %v", err)
			}
			checkLinkConsistent(t, r)
			return r
		}
		r := check(at)
		if r2 := check(at); !reflect.DeepEqual(r, r2) {
			t.Fatal("non-deterministic result")
		}
		r3 := check("1970-01-01T00:00:00Z")
		if (r.Verdict == Invalid) != (r3.Verdict == Invalid) || (r.Verdict == Invalid && *r.Error != *r3.Error) {
			t.Fatalf("INVALID depends on at: %+v vs %+v", r, r3)
		}
	})
}

// splitKeyEvents returns the key events of a fuzzed input: the elements
// of a JSON array, each in canonical form, or else the input itself as
// the only key event (which then reaches P1 as it is).
func splitKeyEvents(b []byte) [][]byte {
	v, err := canonical.Parse(b)
	if err != nil || v.Kind != canonical.KindArray {
		return [][]byte{b}
	}
	out := make([][]byte, 0, len(v.Elems))
	for _, e := range v.Elems {
		out = append(out, canonical.Encode(e))
	}
	return out
}

// TestCheckLinkWith checks the witness checkpoints of CheckLinkWith: the
// root of request/witness-owner, issued by alice-x (a witnessed
// did:warded), is stale for CheckLink, which reads no checkpoints, and
// fresh with the bundle's checkpoints, which make key_revocation "fresh";
// a conflicting checkpoint gives E_KEY_STATE_CONFLICT; more than 256
// checkpoints are INVALID E_SCHEMA.
func TestCheckLinkWith(t *testing.T) {
	var owner, conflict *reqVector
	vs := requestVectors(t)
	for i := range vs {
		switch {
		case strings.HasSuffix(vs[i].id, "-witness-owner"):
			owner = &vs[i]
		case strings.HasSuffix(vs[i].id, "-witness-owner-conflict"):
			conflict = &vs[i]
		}
	}
	if owner == nil || conflict == nil {
		t.Fatal("request/witness-owner or witness-owner-conflict missing")
	}
	parts := func(v *reqVector) (link []byte, sts, kes, cps [][]byte) {
		b, err := canonical.Parse(v.bundle)
		if err != nil {
			t.Fatal(err)
		}
		return elements(t, b, "delegations")[0], elements(t, b, "revocations"), elements(t, b, "key_events"), elements(t, b, "witness_checkpoints")
	}
	link, sts, kes, cps := parts(owner)
	r, err := CheckLink(link, sts, kes, owner.at)
	if err != nil {
		t.Fatal(err)
	}
	checkLinkConsistent(t, r)
	if r.Verdict != Indeterminate || *r.Error != EKeyStateStale || r.DelegationRevocation != nil ||
		len(r.KeyFreshness) != 1 || r.KeyFreshness[0].Freshness != keylog.FreshnessStale {
		j, _ := json.Marshal(r)
		t.Fatalf("CheckLink without checkpoints: %s", j)
	}
	r, err = CheckLinkWith(link, sts, kes, LinkInputs{Checkpoints: cps}, owner.at)
	if err != nil {
		t.Fatal(err)
	}
	checkLinkConsistent(t, r)
	if r.Verdict != Valid || r.KeyRevocation != KeyRevocationFresh || !reflect.DeepEqual(r.KeyFreshness, owner.exp.KeyFreshness) ||
		!reflect.DeepEqual(r.Identities, owner.exp.Identities) {
		j, _ := json.Marshal(r)
		t.Fatalf("CheckLinkWith: %s", j)
	}
	_, _, _, ccps := parts(conflict)
	r, err = CheckLinkWith(link, sts, kes, LinkInputs{Checkpoints: ccps}, conflict.at)
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != Indeterminate || *r.Error != EKeyStateConflict || r.KeyRevocation != KeyRevocationUnsupported {
		j, _ := json.Marshal(r)
		t.Fatalf("CheckLinkWith, conflict: %s", j)
	}
	many := make([][]byte, keylog.MaxCheckpoints+1)
	for i := range many {
		many[i] = cps[0]
	}
	if r, err := CheckLinkWith(link, sts, kes, LinkInputs{Checkpoints: many}, owner.at); err != nil || r.Verdict != Invalid || *r.Error != ESchema {
		t.Fatalf("257 checkpoints: %+v, %v", r, err)
	}
}

// FuzzCheckLinkWith is FuzzCheckLink with a fourth input, the witness
// checkpoints (split as the key events are), so that mutations reach
// CP1–CP7 and KeyFresh; the seeds carry the checkpoints of the request
// vectors of M6.
func FuzzCheckLinkWith(f *testing.F) {
	seeded := 0
	for _, v := range requestVectors(f) {
		b, err := canonical.Parse(v.bundle)
		if err != nil || b.Kind != canonical.KindObject {
			continue
		}
		dels, sts := elements(f, b, "delegations"), elements(f, b, "revocations")
		if len(dels) == 0 {
			continue
		}
		st := []byte(`[]`)
		if len(sts) > 0 {
			st = sts[0]
		}
		kes, cps := []byte(`[]`), []byte(`[]`)
		if a, ok := b.Get("key_events"); ok {
			kes = canonical.Encode(a)
		}
		if a, ok := b.Get("witness_checkpoints"); ok && a.Kind == canonical.KindArray && len(a.Elems) <= keylog.MaxCheckpoints {
			cps = canonical.Encode(a)
			seeded++
		}
		f.Add(dels[0], st, kes, cps)
	}
	if seeded == 0 {
		f.Fatal("no seed with witness checkpoints")
	}
	const at = "2026-12-10T09:03:00Z"
	f.Fuzz(func(t *testing.T, link, status, kes, cps []byte) {
		keyEvents, checkpoints := splitKeyEvents(kes), splitKeyEvents(cps)
		check := func(at string) LinkResult {
			r, err := CheckLinkWith(link, [][]byte{status}, keyEvents, LinkInputs{Checkpoints: checkpoints}, at)
			if err != nil {
				t.Fatalf("unexpected error %v", err)
			}
			checkLinkConsistent(t, r)
			return r
		}
		r := check(at)
		if r2 := check(at); !reflect.DeepEqual(r, r2) {
			t.Fatal("non-deterministic result")
		}
		r3 := check("1970-01-01T00:00:00Z")
		if (r.Verdict == Invalid) != (r3.Verdict == Invalid) || (r.Verdict == Invalid && *r.Error != *r3.Error) {
			t.Fatalf("INVALID depends on at: %+v vs %+v", r, r3)
		}
	})
}
