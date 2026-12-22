// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/authority"
)

func TestIsAction(t *testing.T) {
	for s, want := range map[string]bool{
		"agreement.consent":   true,
		"agreement":           true,
		"a.b.c.d":             true,
		"a.b.c.d.e":           false, // at most 4 segments
		"agreement.*":         false,
		"Agreement.consent":   false,
		"agreement.consent\n": false,
		"agreement.":          false,
		".consent":            false,
		"a..b":                false,
		"":                    false,
		"a-1.b-2":             true,
		"1a":                  false,
	} {
		if got := isAction(s); got != want {
			t.Errorf("isAction(%q) = %v, want %v", s, got, want)
		}
	}
}

// base returns a parent/child pair that attenuates correctly.
func basePair() (*parsedDelegation, *parsedDelegation) {
	p := &parsedDelegation{actions: []string{"agreement.consent", "x"}, roles: []string{"r1", "r2"},
		delegate: 2, notBefore: "2026-12-08T00:00:00Z", notAfter: "2027-01-08T00:00:00Z"}
	c := &parsedDelegation{actions: []string{"agreement.consent"}, roles: []string{"r1"},
		delegate: 1, notBefore: "2026-12-08T00:00:00Z", notAfter: "2027-01-08T00:00:00Z"}
	return p, c
}

func TestAttenuates(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(p, c *parsedDelegation)
		want bool
	}{
		{"baseline", func(p, c *parsedDelegation) {}, true},
		{"equal sets", func(p, c *parsedDelegation) { c.actions, c.roles = p.actions, p.roles }, true},
		{"extra action", func(p, c *parsedDelegation) { c.actions = []string{"agreement.consent", "y"} }, false},
		{"extra role", func(p, c *parsedDelegation) { c.roles = []string{"r3"} }, false},
		{"agreements dropped", func(p, c *parsedDelegation) { p.agreements = []string{"a"} }, false},
		{"agreements subset", func(p, c *parsedDelegation) { p.agreements, c.agreements = []string{"a", "b"}, []string{"b"} }, true},
		{"agreements not subset", func(p, c *parsedDelegation) { p.agreements, c.agreements = []string{"a"}, []string{"a", "b"} }, false},
		{"agreements added by child", func(p, c *parsedDelegation) { c.agreements = []string{"a"} }, true},
		{"counterparties dropped", func(p, c *parsedDelegation) { p.counterparties = []string{"k"} }, false},
		{"counterparties not subset", func(p, c *parsedDelegation) { p.counterparties, c.counterparties = []string{"k"}, []string{"j"} }, false},
		{"commitments dropped", func(p, c *parsedDelegation) { p.commitNone = true }, false},
		{"commitments kept", func(p, c *parsedDelegation) { p.commitNone, c.commitNone = true, true }, true},
		{"commitments added by child", func(p, c *parsedDelegation) { c.commitNone = true }, true},
		{"parent delegate 0", func(p, c *parsedDelegation) { p.delegate, c.delegate = 0, 0 }, false},
		{"child delegate equal", func(p, c *parsedDelegation) { c.delegate = 2 }, false},
		{"child delegate smaller by 2", func(p, c *parsedDelegation) { c.delegate = 0 }, true},
		{"not_before earlier", func(p, c *parsedDelegation) { c.notBefore = "2026-12-07T23:59:59Z" }, false},
		{"not_before later", func(p, c *parsedDelegation) { c.notBefore = "2026-12-08T00:00:01Z" }, true},
		{"not_after later", func(p, c *parsedDelegation) { c.notAfter = "2027-01-08T00:00:01Z" }, false},
		{"not_after earlier", func(p, c *parsedDelegation) { c.notAfter = "2027-01-07T23:59:59Z" }, true},
	} {
		p, c := basePair()
		tc.mod(p, c)
		if got := attenuates(p, c); got != tc.want {
			t.Errorf("%s: attenuates = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestFreshnessBoundaries checks RFC-0003 §9 conditions 1–4 at their
// boundaries, and the greatest issued_at of §10.3.
func TestFreshnessBoundaries(t *testing.T) {
	const at = "2026-12-08T12:00:00Z"
	d := &parsedDelegation{id: "D", issuer: "alice", checkStatus: true, maxAge: 86400}
	st := func(issuer, issuedAt string, active ...string) *parsedStatus {
		m := map[string]bool{}
		for _, a := range active {
			m[a] = true
		}
		return &parsedStatus{issuer: issuer, issuedAt: issuedAt, active: m, usable: true}
	}
	for _, tc := range []struct {
		name     string
		at       string
		maxAge   int64
		statuses []*parsedStatus
		want     string // "" = not fresh
	}{
		{"lower bound inclusive", at, 86400, []*parsedStatus{st("alice", "2026-12-07T12:00:00Z", "D")}, "2026-12-07T12:00:00Z"},
		{"one second below", at, 86400, []*parsedStatus{st("alice", "2026-12-07T11:59:59Z", "D")}, ""},
		{"upper bound inclusive", at, 86400, []*parsedStatus{st("alice", at, "D")}, at},
		{"future status", at, 86400, []*parsedStatus{st("alice", "2026-12-08T12:00:01Z", "D")}, ""},
		{"other issuer", at, 86400, []*parsedStatus{st("bob", at, "D")}, ""},
		{"not listed", at, 86400, []*parsedStatus{st("alice", at, "E")}, ""},
		{"greatest wins", at, 86400, []*parsedStatus{
			st("alice", "2026-12-08T08:00:00Z", "D"), st("alice", "2026-12-08T10:00:00Z", "D"),
			st("alice", "2026-12-08T13:00:00Z", "D"), st("alice", "2026-12-08T09:00:00Z", "D")}, "2026-12-08T10:00:00Z"},
		{"negative lower bound", "0001-01-01T00:01:00Z", 86400, []*parsedStatus{st("alice", "0001-01-01T00:00:00Z", "D")}, "0001-01-01T00:00:00Z"},
		{"max_age 60 bound", at, 60, []*parsedStatus{st("alice", "2026-12-08T11:59:00Z", "D")}, "2026-12-08T11:59:00Z"},
		{"max_age 60 beyond", at, 60, []*parsedStatus{st("alice", "2026-12-08T11:58:59Z", "D")}, ""},
		{"max_age one year across a leap day", "2028-03-01T00:00:00Z", 31536000, []*parsedStatus{st("alice", "2027-03-02T00:00:00Z", "D")}, "2027-03-02T00:00:00Z"},
		{"max_age one year across a leap day, beyond", "2028-03-01T00:00:00Z", 31536000, []*parsedStatus{st("alice", "2027-03-01T23:59:59Z", "D")}, ""},
	} {
		d.maxAge = tc.maxAge
		c := &chainContext{statuses: tc.statuses, at: tc.at}
		got, fresh := c.freshness(d)
		if fresh != (tc.want != "") || got != tc.want {
			t.Errorf("%s: freshness = (%q, %v), want %q", tc.name, got, fresh, tc.want)
		}
	}
}

// fakeChain builds n usable links alice -> a1 -> a2 ... with ids L1..Ln
// (L1 the root), all check=none and attenuating.
func fakeChain(n int) map[string]*parsedDelegation {
	m := map[string]*parsedDelegation{}
	issuer := "alice"
	for k := 1; k <= n; k++ {
		d := &parsedDelegation{
			id: fmt.Sprint("L", k), issuer: issuer, audience: fmt.Sprint("a", k),
			actions: []string{"agreement.consent"}, roles: []string{"r"}, delegate: int64(max(0, 8-k)),
			notBefore: "2026-12-08T00:00:00Z", notAfter: "2026-12-09T00:00:00Z", usable: true,
		}
		if k > 1 {
			d.parent = fmt.Sprint("L", k-1)
		}
		m[d.id] = d
		issuer = d.audience
	}
	return m
}

// TestVerifyChainResolution checks C10 on hand-built chains (no
// signatures): lengths 1, 8 and 9, a missing root, an unusable link and
// the precedence of C10 over C12.
func TestVerifyChainResolution(t *testing.T) {
	run := func(m map[string]*parsedDelegation, leaf string, signer string) chainOutcome {
		c := &chainContext{versionID: "A", participants: map[string]string{"alice": "r", "bob": "r"},
			byID: m, revoked: map[[2]string]bool{}, at: "2026-12-08T12:00:00Z"}
		return c.verifyChain("alice", signer, leaf, "r")
	}
	if out := run(fakeChain(1), "L1", "a1"); out.kind != outcomeCounted || !reflect.DeepEqual(out.entry.Chain, []string{"L1"}) || !out.unchecked {
		t.Fatalf("1 link: %+v", out)
	}
	out := run(fakeChain(8), "L8", "a8")
	if out.kind != outcomeCounted || len(out.entry.Chain) != 8 || out.entry.Chain[0] != "L1" || out.entry.Chain[7] != "L8" {
		t.Fatalf("8 links: %+v", out)
	}
	for _, st := range out.entry.StatusTimes {
		if st != nil {
			t.Fatal("check=none links must have null status times")
		}
	}
	if out := run(fakeChain(9), "L9", "a9"); out.kind != outcomeFail || out.code != EAuthorityChain {
		t.Fatalf("9 links: %+v", out)
	}
	m := fakeChain(9)
	delete(m, "L1")
	if out := run(m, "L9", "a9"); out.kind != outcomeFail || out.code != EAuthorityChain {
		t.Fatalf("9 links, root missing: %+v", out)
	}
	m = fakeChain(3)
	delete(m, "L1")
	m["L3"].actions = []string{"agreement.consent", "more"} // amplifies L2
	if out := run(m, "L3", "a3"); out.kind != outcomeNote || out.code != EAuthorityMissing {
		t.Fatalf("missing before amplification: %+v", out)
	}
	m = fakeChain(3)
	m["L2"].usable = false
	if out := run(m, "L3", "a3"); out.kind != outcomeUncounted {
		t.Fatalf("unusable link: %+v", out)
	}
	m = fakeChain(3)
	if out := run(m, "L3", "a2"); out.kind != outcomeFail || out.code != EAuthorityChain {
		t.Fatalf("wrong signer: %+v", out)
	}
	m = fakeChain(2)
	m["L2"].audience = "bob" // a participant
	if out := run(m, "L2", "bob"); out.kind != outcomeFail || out.code != EScope {
		t.Fatalf("participant audience: %+v", out)
	}
}

// TestInScopeExactVersionAndRoot checks C13 under warded/0.8 (RFC-0003
// §7.3): a leaf agreements caveat is matched against version_id, and an
// agreement with base or resolves needs an agreements caveat on the root,
// whatever the leaf says.
func TestInScopeExactVersionAndRoot(t *testing.T) {
	link := func(agreements, counterparties []string) *parsedDelegation {
		return &parsedDelegation{actions: []string{authority.ActionConsent}, roles: []string{"r"},
			agreements: agreements, counterparties: counterparties, audience: "delegate"}
	}
	for _, tc := range []struct {
		name      string
		needsRoot bool
		chain     []*parsedDelegation
		want      bool
	}{
		{"v1, leaf lists the version", false, []*parsedDelegation{link([]string{"V"}, nil)}, true},
		{"v1, leaf lists another version", false, []*parsedDelegation{link([]string{"W"}, nil)}, false},
		{"v1, counterparties only", false, []*parsedDelegation{link(nil, []string{"bob"})}, true},
		{"amendment, counterparties only", true, []*parsedDelegation{link(nil, []string{"bob"})}, false},
		{"amendment, root lists the version", true, []*parsedDelegation{link([]string{"V"}, nil)}, true},
		{"amendment, root lists another version", true, []*parsedDelegation{link([]string{"W"}, nil)}, false},
		{"amendment, open root re-delegated to an exact child", true,
			[]*parsedDelegation{link(nil, []string{"bob"}), link([]string{"V"}, []string{"bob"})}, false},
		{"amendment, exact root and exact child", true,
			[]*parsedDelegation{link([]string{"V"}, nil), link([]string{"V"}, nil)}, true},
		{"v1, open root re-delegated to an exact child", false,
			[]*parsedDelegation{link(nil, []string{"bob"}), link([]string{"V"}, []string{"bob"})}, true},
	} {
		c := &chainContext{versionID: "V", needsRootScope: tc.needsRoot, participants: map[string]string{"alice": "r", "bob": "r"}}
		if got := c.inScope(tc.chain, "alice", "r"); got != tc.want {
			t.Errorf("%s: inScope = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestInvalidIndependentOfTime verifies every INVALID vector at several
// times and requires the identical result (RFC-0004 §8.1, §9.1).
func TestInvalidIndependentOfTime(t *testing.T) {
	var index struct{ Agreement []string }
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	times := []string{"0001-01-01T00:00:00Z", "2026-12-08T11:59:59Z", "2027-06-01T00:00:00Z", "9999-12-31T23:59:59Z"}
	for _, p := range index.Agreement {
		var d vectorDescriptor
		db, _ := os.ReadFile(filepath.Join(vectorsDir, p, "vector.json"))
		if err := json.Unmarshal(db, &d); err != nil {
			t.Fatal(err)
		}
		if d.Expected.Verdict != Invalid {
			continue
		}
		bundle, _ := os.ReadFile(filepath.Join(vectorsDir, p, "bundle.json"))
		for _, at := range times {
			got, err := VerifyWithHistory(bundle, at, d.history(t, filepath.Join(vectorsDir, p)))
			if err != nil || !reflect.DeepEqual(got, d.Expected) {
				t.Errorf("%s at %s: %+v", p, at, got)
			}
		}
	}
}

// TestCheckDelegationRootCaveat checks the warded/0.3 D1 rule of RFC-0003
// §4.1: a root carries agreements or counterparties, or both; a non-root
// link is not constrained by this rule (C12 handles it).
func TestCheckDelegationRootCaveat(t *testing.T) {
	alice, agent := key("alice"), key("agent-a")
	base := authority.Delegation{
		Issuer: didOf(alice), Audience: didOf(agent), Nonce: make([]byte, 16),
		Actions: []string{authority.ActionConsent}, Roles: []string{"member"},
		NotBefore: "2026-12-08T00:00:00Z", NotAfter: "2027-01-08T00:00:00Z",
		Check: authority.CheckStatus, MaxAge: 86400,
	}
	aid := "sha256:" + strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name string
		mod  func(d *authority.Delegation)
		want bool
	}{
		{"root without caveats", func(d *authority.Delegation) {}, false},
		{"root with agreements", func(d *authority.Delegation) { d.Agreements = []string{aid} }, true},
		{"root with counterparties", func(d *authority.Delegation) { d.Counterparties = []string{didOf(key("bob"))} }, true},
		{"root with both", func(d *authority.Delegation) {
			d.Agreements, d.Counterparties = []string{aid}, []string{didOf(key("bob"))}
		}, true},
		{"root with only commitments none", func(d *authority.Delegation) { d.CommitmentsNone = true }, false},
		{"root with empty agreements", func(d *authority.Delegation) { d.Agreements = []string{} }, false},
		{"non-root without caveats", func(d *authority.Delegation) { d.Parent = aid }, true},
	} {
		d := base
		tc.mod(&d)
		_, ok := checkDelegation(authority.SignDelegation(d.Value(), alice))
		if ok != tc.want {
			t.Errorf("%s: checkDelegation ok = %v, want %v", tc.name, ok, tc.want)
		}
	}
}
