// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/negotiation"
)

type negDescriptor struct {
	ID               string            `json:"id"`
	VerificationTime string            `json:"verification_time"`
	Expected         NegotiationResult `json:"expected"`
	historyDescriptor
	hist keylog.History // the supplied key history
}

// readNegVectors lists the negotiation vectors that expect a result
// (TestHistoryUsageErrors runs the others).
func readNegVectors(t *testing.T) []string {
	t.Helper()
	var index struct {
		Negotiation []string `json:"negotiation"`
	}
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range index.Negotiation {
		if d, _ := loadNegVector(t, p); !d.ExpectedUsageError {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		t.Fatal("no negotiation vectors")
	}
	return out
}

func loadNegVector(t *testing.T, path string) (negDescriptor, []byte) {
	t.Helper()
	dir := filepath.Join(vectorsDir, path)
	var d negDescriptor
	db, err := os.ReadFile(filepath.Join(dir, "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(db, &d); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "negotiation.json"))
	if err != nil {
		t.Fatal(err)
	}
	d.hist = d.history(t, dir)
	return d, b
}

// TestNegotiationVectors runs VerifyNegotiation over every negotiation
// vector and requires an exact match of every result field. For every
// candidate, it also checks standalone versus embedded equivalence
// (RFC-0005 §9.8, testvectors/README.md): the embedded element verified
// alone with the same supplied key history, both from its original bytes in
// negotiation.json and from its canonical bytes, gives exactly the
// hand-written result of the candidate with that version_id in the vector's
// expected object.
func TestNegotiationVectors(t *testing.T) {
	for _, path := range readNegVectors(t) {
		t.Run(filepath.Base(path), func(t *testing.T) {
			d, b := loadNegVector(t, path)
			got, err := VerifyNegotiationWithHistory(b, d.VerificationTime, d.hist)
			if err != nil {
				t.Fatalf("malformed vector: %v", err)
			}
			if !reflect.DeepEqual(got, d.Expected) {
				gj, _ := json.Marshal(got)
				ej, _ := json.Marshal(d.Expected)
				t.Fatalf("result mismatch\n got: %s\nwant: %s", gj, ej)
			}
			checkNegConsistent(t, got)
			if len(d.Expected.Candidates) == 0 {
				return
			}
			checkStandaloneEquivalence(t, b, d)
		})
	}
}

// checkStandaloneEquivalence checks RFC-0005 §9.8 for the vector bytes b:
// for each expected candidate, the element of agreements with that vid,
// verified alone from its original byte substring and from its canonical
// bytes, gives exactly the expected candidate result. The element's
// original bytes are taken from the raw file (json.RawMessage keeps them
// verbatim), so this does not reuse the verifier's own encoding.
func checkStandaloneEquivalence(t *testing.T, b []byte, d negDescriptor) {
	t.Helper()
	var raw struct {
		Agreements []json.RawMessage `json:"agreements"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	byVID := map[string]json.RawMessage{}
	for _, el := range raw.Agreements {
		v, err := canonical.Parse(el)
		if err != nil {
			t.Fatalf("embedded element does not parse alone: %v", err)
		}
		agr, _ := v.Get("agreement")
		byVID[agreement.VersionID(agr)] = el
	}
	for _, c := range d.Expected.Candidates {
		el, present := byVID[c.VersionID]
		if present != (c.Result != nil) {
			t.Fatalf("candidate %s: content present %v, expected result %v", c.VersionID, present, c.Result)
		}
		if !present {
			continue
		}
		v, _ := canonical.Parse(el)
		for what, input := range map[string][]byte{"original bytes": el, "canonical bytes": canonical.Encode(v)} {
			alone, err := VerifyWithHistory(input, d.VerificationTime, d.hist)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(alone, *c.Result) {
				aj, _ := json.Marshal(alone)
				ej, _ := json.Marshal(*c.Result)
				t.Fatalf("candidate %s: standalone (%s) %s, expected embedded %s", c.VersionID, what, aj, ej)
			}
		}
	}
}

// TestNegotiationPermutations shuffles events and agreements of every
// vector that is not INVALID and checks that only error may change
// (RFC-0005 §13); for these vectors, error cannot change either, since
// each step notes a single code and notes are ordered by step (§11.3).
func TestNegotiationPermutations(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, path := range readNegVectors(t) {
		d, b := loadNegVector(t, path)
		if d.Expected.Verdict == Invalid || len(b) > 64<<10 {
			continue
		}
		root, err := canonical.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 5; i++ {
			v := root.Clone()
			for _, name := range []string{"events", "agreements"} {
				for j := range v.Members {
					if v.Members[j].Name == name && v.Members[j].Value.Kind == canonical.KindArray {
						el := v.Members[j].Value.Elems
						rng.Shuffle(len(el), func(a, b int) { el[a], el[b] = el[b], el[a] })
					}
				}
			}
			got, err := VerifyNegotiationWithHistory(canonical.Encode(v), d.VerificationTime, d.hist)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, d.Expected) {
				gj, _ := json.Marshal(got)
				t.Fatalf("%s: permutation changed the result: %s", path, gj)
			}
		}
	}
}

// TestNegotiationInvalidIndependentOfTime: INVALID and its code depend
// only on the bytes (RFC-0005 §11.1); so do every field but state, the
// candidates' status and result, and the conflicts' missing_instruments,
// effective and status (§9.1), including key_revocation, identities,
// key_basis and key_snapshots (the key steps K1–K9 and V9 never read at).
func TestNegotiationInvalidIndependentOfTime(t *testing.T) {
	for _, path := range readNegVectors(t) {
		d, b := loadNegVector(t, path)
		for _, other := range []string{"0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z"} {
			got, _ := VerifyNegotiationWithHistory(b, other, d.hist)
			if got.Verdict != d.Expected.Verdict || !reflect.DeepEqual(got.Error, d.Expected.Error) ||
				!reflect.DeepEqual(got.NegotiationID, d.Expected.NegotiationID) || !reflect.DeepEqual(got.Members, d.Expected.Members) ||
				!reflect.DeepEqual(got.Heads, d.Expected.Heads) || !reflect.DeepEqual(got.Inert, d.Expected.Inert) ||
				!reflect.DeepEqual(got.IgnoredAgreements, d.Expected.IgnoredAgreements) || len(got.Candidates) != len(d.Expected.Candidates) ||
				got.KeyRevocation != d.Expected.KeyRevocation || !reflect.DeepEqual(got.Identities, d.Expected.Identities) ||
				!reflect.DeepEqual(got.KeyBasis, d.Expected.KeyBasis) || !reflect.DeepEqual(got.KeySnapshots, d.Expected.KeySnapshots) {
				t.Fatalf("%s at %s: fields that depend only on the bytes changed", path, other)
			}
			for i, c := range got.Candidates {
				w := d.Expected.Candidates[i]
				if c.VersionID != w.VersionID || !reflect.DeepEqual(c.Proposals, w.Proposals) || !reflect.DeepEqual(c.Participants, w.Participants) ||
					!reflect.DeepEqual(c.RejectedBy, w.RejectedBy) || c.Withdrawn != w.Withdrawn ||
					!reflect.DeepEqual(c.Version, w.Version) || !reflect.DeepEqual(c.AgreementID, w.AgreementID) || c.AmendsOrigin != w.AmendsOrigin {
					t.Fatalf("%s at %s: candidate %s changed", path, other, c.VersionID)
				}
			}
			if len(got.Conflicts) != len(d.Expected.Conflicts) || (got.Conflicts == nil) != (d.Expected.Conflicts == nil) {
				t.Fatalf("%s at %s: conflicts changed", path, other)
			}
			for i, c := range got.Conflicts {
				w := d.Expected.Conflicts[i]
				if !reflect.DeepEqual(c.Versions, w.Versions) || !reflect.DeepEqual(c.Subjects, w.Subjects) ||
					!reflect.DeepEqual(c.Declarations, w.Declarations) || !reflect.DeepEqual(c.DeclaredBy, w.DeclaredBy) ||
					!reflect.DeepEqual(c.Affected, w.Affected) || len(c.Resolutions) != len(w.Resolutions) {
					t.Fatalf("%s at %s: conflict %v changed", path, other, c.Versions)
				}
				for j, res := range c.Resolutions {
					wr := w.Resolutions[j]
					if res.VersionID != wr.VersionID || res.Outcome != wr.Outcome || !reflect.DeepEqual(res.MissingAffected, wr.MissingAffected) {
						t.Fatalf("%s at %s: resolution %s changed", path, other, res.VersionID)
					}
				}
			}
		}
	}
}

func TestVerifyNegotiationInvalidTime(t *testing.T) {
	for _, bad := range []string{"", "2026-12-08T12:00:00", "2026-02-29T00:00:00Z", "2026-12-08T12:00:00+00:00"} {
		if _, err := VerifyNegotiation([]byte(`{}`), bad); err != ErrInvalidTime {
			t.Errorf("%q: err %v", bad, err)
		}
	}
}

// TestEmbeddedDepth31 checks RFC-0005 §7.3: an element of depth 31 makes
// the negotiation bundle E_DEPTH, while the same element alone (depth 31)
// halts at RFC-0004 B1 (spec warded/0.9); depth 30 embedded parses.
func TestEmbeddedDepth31(t *testing.T) {
	deep := func(arrays int) canonical.Value {
		x := canonical.Array()
		for i := 1; i < arrays; i++ {
			x = canonical.Array(x)
		}
		return canonical.Object(canonical.M("spec", canonical.String("warded/0.9")),
			canonical.M("agreement", canonical.Object(canonical.M("x", x))))
	}
	alone, err := Verify(canonical.Encode(deep(29)), at)
	if err != nil || alone.Verdict != Indeterminate || *alone.Error != EUnsupportedSpec {
		t.Fatalf("alone: %+v %v", alone, err)
	}
	f := newNegFixture()
	for _, tc := range []struct {
		arrays int
		want   string
	}{{29, "E_DEPTH"}, {28, ""}} {
		el := deep(tc.arrays)
		agr, _ := el.Get("agreement")
		events := f.mvp(agreement.VersionID(agr))
		r := f.verify(t, events, []canonical.Value{el})
		if tc.want != "" {
			if r.Verdict != Invalid || *r.Error != tc.want {
				t.Fatalf("%d arrays: %+v", tc.arrays, r)
			}
			continue
		}
		// Depth 30: parses; the candidate's inner run halts at B1.
		if r.Verdict != Valid || len(r.Candidates) != 1 || r.Candidates[0].Result.Verdict != Indeterminate ||
			r.Candidates[0].Participants != nil || r.Candidates[0].Version != nil || r.Candidates[0].AgreementID != nil ||
			r.Candidates[0].Status != StatusPending {
			t.Fatalf("%d arrays: %+v", tc.arrays, r)
		}
	}
}

// negFixture builds small negotiations with the verifier test keys.
type negFixture struct {
	genesis canonical.Value
	nid     string
}

func newNegFixture() negFixture {
	g := negotiation.Genesis{Nonce: make([]byte, 16), CreatedAt: "2026-12-08T09:00:00Z", Title: "t",
		Founders: []string{didOf(key("p0")), didOf(key("p1"))}}.Value()
	return negFixture{genesis: g, nid: negotiation.NegotiationID(g)}
}

type fixEvent struct {
	env canonical.Value
	id  string
}

func (f negFixture) ev(signer string, e negotiation.Event, prev ...fixEvent) fixEvent {
	sk := key(signer)
	e.NegotiationID, e.Actor = f.nid, didOf(sk)
	if e.SignedAt == "" {
		e.SignedAt = "2026-12-08T09:10:00Z"
	}
	for _, p := range prev {
		e.Prev = append(e.Prev, p.id)
	}
	p := e.Value()
	return fixEvent{env: negotiation.Sign(p, sk), id: negotiation.EventID(p)}
}

// mvp: p0 and p1 join, p1 proposes vid.
func (f negFixture) mvp(vid string) []fixEvent {
	j0 := f.ev("p0", negotiation.Event{Kind: negotiation.KindJoin})
	j1 := f.ev("p1", negotiation.Event{Kind: negotiation.KindJoin})
	p := f.ev("p1", negotiation.Event{Kind: negotiation.KindPropose, Agreement: vid}, j0, j1)
	return []fixEvent{j0, j1, p}
}

func (f negFixture) bytes(events []fixEvent, agreements []canonical.Value) []byte {
	envs := make([]canonical.Value, len(events))
	for i, e := range events {
		envs[i] = e.env
	}
	return canonical.Encode(negotiation.Bundle(f.genesis, envs, agreements))
}

func (f negFixture) verify(t *testing.T, events []fixEvent, agreements []canonical.Value) NegotiationResult {
	t.Helper()
	r, err := VerifyNegotiation(f.bytes(events, agreements), at)
	if err != nil {
		t.Fatal(err)
	}
	checkNegConsistent(t, r)
	return r
}

// TestNegotiationAdmission exercises the member-invite checks of
// RFC-0005 §9.7 on small graphs, including the precedence of the checks.
func TestNegotiationAdmission(t *testing.T) {
	f := newNegFixture()
	agr, cs := build(2) // participants p0, p1
	vid := agreement.VersionID(agr)
	b := agreement.Bundle(agr, cs...)
	base := f.mvp(vid)
	j0, j1, p := base[0], base[1], base[2]
	J := func(signer string, invite string, prev ...fixEvent) fixEvent {
		return f.ev(signer, negotiation.Event{Kind: negotiation.KindJoin, Invite: invite}, prev...)
	}
	inv := func(signer, invitee string, proposal fixEvent, prev ...fixEvent) fixEvent {
		return f.ev(signer, negotiation.Event{Kind: negotiation.KindInvite, Invitee: didOf(key(invitee)), Proposal: proposal.id}, prev...)
	}
	inertCode := func(r NegotiationResult, e fixEvent) string {
		for _, x := range r.Inert {
			if x.Event == e.id {
				return x.Code
			}
		}
		return ""
	}

	// A non-founder p2 joins through an invite; outsider events are inert.
	i2 := inv("p0", "p2", p, p)
	j2 := J("p2", i2.id, i2)
	r := f.verify(t, []fixEvent{j0, j1, p, i2, j2}, []canonical.Value{b})
	if r.Verdict != Valid || len(r.Members) != 3 || len(r.Inert) != 0 || r.Candidates[0].Status != StatusAccepted || *r.State != StateResolved {
		t.Fatalf("baseline: %+v", r)
	}

	// Before any founder joins, nothing can be admitted (§5.3): a propose
	// by p0 without p0's join is inert E_NOT_MEMBER.
	early := f.ev("p0", negotiation.Event{Kind: negotiation.KindPropose, Agreement: vid})
	r = f.verify(t, []fixEvent{early}, []canonical.Value{b})
	if inertCode(r, early) != ENotMember || len(r.Candidates) != 0 || len(r.IgnoredAgreements) != 1 || *r.State != StateOpen {
		t.Fatalf("propose before join: %+v", r)
	}

	// Check order for invite: E_NOT_MEMBER precedes E_CAUSALITY and
	// E_SELF_INVITE; E_CAUSALITY precedes E_SELF_INVITE.
	outsiderSelf := inv("p3", "p3", p, j0)
	memberSelfNoCause := inv("p0", "p0", p, j0)
	r = f.verify(t, []fixEvent{j0, j1, p, outsiderSelf, memberSelfNoCause}, []canonical.Value{b})
	if inertCode(r, outsiderSelf) != ENotMember || inertCode(r, memberSelfNoCause) != ECausality {
		t.Fatalf("invite check order: %+v", r.Inert)
	}

	// Withdraw: E_CAUSALITY precedes E_NOT_PROPOSER; the proposer's own
	// withdraw is admitted and makes the candidate WITHDRAWN when no
	// consent makes it ACCEPTED.
	draft := agreement.Bundle(agr)
	wOther := f.ev("p0", negotiation.Event{Kind: negotiation.KindWithdraw, Proposal: p.id}, p)
	wOtherNoCause := f.ev("p0", negotiation.Event{Kind: negotiation.KindWithdraw, Proposal: p.id, SignedAt: "2026-12-08T09:11:00Z"}, j0)
	wOwn := f.ev("p1", negotiation.Event{Kind: negotiation.KindWithdraw, Proposal: p.id}, p)
	r = f.verify(t, []fixEvent{j0, j1, p, wOther, wOtherNoCause, wOwn}, []canonical.Value{draft})
	if inertCode(r, wOther) != ENotProposer || inertCode(r, wOtherNoCause) != ECausality || inertCode(r, wOwn) != "" ||
		r.Candidates[0].Status != StatusWithdrawn || *r.State != StateNoAgreement {
		t.Fatalf("withdraw: %+v", r)
	}

	// counters must name an admitted propose in Anc(e).
	cBad := f.ev("p0", negotiation.Event{Kind: negotiation.KindPropose, Agreement: vid, Counters: p.id}, j0)
	cGood := f.ev("p0", negotiation.Event{Kind: negotiation.KindPropose, Agreement: vid, Counters: p.id}, p)
	r = f.verify(t, []fixEvent{j0, j1, p, cBad, cGood}, []canonical.Value{b})
	if inertCode(r, cBad) != ECausality || inertCode(r, cGood) != "" || !reflect.DeepEqual(r.Candidates[0].Counters, []string{p.id}) ||
		len(r.Candidates[0].Proposals) != 2 || len(r.Candidates[0].Proposers) != 2 {
		t.Fatalf("counters: %+v", r)
	}

	// Duplicate joins are admitted with no further effect.
	j0again := f.ev("p0", negotiation.Event{Kind: negotiation.KindJoin, SignedAt: "2026-12-08T09:12:00Z"}, p)
	r = f.verify(t, []fixEvent{j0, j1, p, j0again}, []canonical.Value{b})
	if len(r.Members) != 2 || len(r.Inert) != 0 || !reflect.DeepEqual(r.Heads, []string{j0again.id}) {
		t.Fatalf("duplicate join: %+v", r)
	}

	// A join cannot cite a join or a propose as its invite.
	jBad := J("p2", p.id, p)
	r = f.verify(t, []fixEvent{j0, j1, p, jBad}, []canonical.Value{b})
	if inertCode(r, jBad) != ENotInvited {
		t.Fatalf("join citing a propose: %+v", r)
	}
}

// TestNegotiationSteps covers verdict-level paths of RFC-0005 §9.2–§9.8
// not reached by the vectors' scenario.
func TestNegotiationSteps(t *testing.T) {
	f := newNegFixture()
	agr, cs := build(2)
	vid := agreement.VersionID(agr)
	b := agreement.Bundle(agr, cs...)
	base := f.mvp(vid)
	for _, tc := range []struct {
		name  string
		input []byte
		want  string // verdict code; "" for VALID
	}{
		{"not an object", []byte(`[]`), ESchema},
		{"spec not a string", []byte(`{"spec":4}`), ESchema},
		{"spec only, unsupported", []byte(`{"spec":"warded/1.0"}`), EUnsupportedSpec},
		{"spec warded/0.5", []byte(`{"type":"warded.negotiation-bundle","spec":"warded/0.5","negotiation":{},"events":[]}`), EUnsupportedSpec},
		{"spec warded/0.6", []byte(`{"type":"warded.negotiation-bundle","spec":"warded/0.6","negotiation":{},"events":[]}`), EUnsupportedSpec},
		// The continuity set covers lineage elements only (RFC-0004 §4.1).
		{"spec warded/0.7", []byte(`{"type":"warded.negotiation-bundle","spec":"warded/0.7","negotiation":{},"events":[]}`), EUnsupportedSpec},
		{"negotiation not an object", []byte(`{"type":"warded.negotiation-bundle","spec":"warded/0.8","negotiation":[],"events":[]}`), ESchema},
		{"events missing", []byte(`{"type":"warded.negotiation-bundle","spec":"warded/0.8","negotiation":{}}`), ESchema},
		{"empty genesis", []byte(`{"type":"warded.negotiation-bundle","spec":"warded/0.8","negotiation":{},"events":[]}`), ESchema},
		{"key_events not an array", []byte(`{"type":"warded.negotiation-bundle","spec":"warded/0.8","negotiation":{},"events":[],"key_events":null}`), ESchema},
		{"valid", f.bytes(base, []canonical.Value{b}), ""},
		{"agreements absent with a proposal", f.bytes(base, nil), EProposalContentMissing},
		{"agreement member not an object", f.bytes(base, []canonical.Value{canonical.Object(canonical.M("agreement", canonical.String("x")))}), ESchema},
		{"unreferenced before O1 of a later element", f.bytes(base[:2], []canonical.Value{b, canonical.Int(1)}), EUnreferencedAgreement},
		{"duplicate before unreferenced", f.bytes(base, []canonical.Value{b, b}), EDuplicateAgreement},
	} {
		r, err := VerifyNegotiation(tc.input, at)
		if err != nil {
			t.Fatal(err)
		}
		checkNegConsistent(t, r)
		got := ""
		if r.Error != nil {
			got = *r.Error
		}
		if got != tc.want {
			t.Errorf("%s: %s %q, want %q", tc.name, r.Verdict, got, tc.want)
		}
	}
}

// TestCheckEventSchema is a table of V1 cases on the payload.
func TestCheckEventSchema(t *testing.T) {
	f := newNegFixture()
	h := "sha256:" + strings.Repeat("ab", 32)
	h2 := "sha256:" + strings.Repeat("cd", 32)
	ok := negotiation.Event{NegotiationID: f.nid, Actor: didOf(key("p0")), Kind: negotiation.KindReject, SignedAt: "2026-12-08T09:10:00Z", Proposal: h}
	S := canonical.String
	for _, tc := range []struct {
		name string
		mod  func(p canonical.Value) canonical.Value
		want bool
	}{
		{"valid reject", func(p canonical.Value) canonical.Value { return p }, true},
		{"reason 1024 bytes", func(p canonical.Value) canonical.Value { p.Set("reason", S(strings.Repeat("é", 512))); return p }, true},
		{"reason 1025 bytes", func(p canonical.Value) canonical.Value { p.Set("reason", S(strings.Repeat("é", 512)+"x")); return p }, false},
		{"reason empty", func(p canonical.Value) canonical.Value { p.Set("reason", S("")); return p }, false},
		{"kind not a string", func(p canonical.Value) canonical.Value { p.Set("kind", canonical.Int(1)); return p }, false},
		{"kind uppercase", func(p canonical.Value) canonical.Value { p.Set("kind", S("Reject")); return p }, false},
		{"proposal not a hashref", func(p canonical.Value) canonical.Value { p.Set("proposal", S("sha256:AB")); return p }, false},
		{"prev not an array", func(p canonical.Value) canonical.Value { p.Set("prev", S(h)); return p }, false},
		{"prev element not a hashref", func(p canonical.Value) canonical.Value { p.Set("prev", canonical.Array(S("x"))); return p }, false},
		{"signed_at with offset", func(p canonical.Value) canonical.Value { p.Set("signed_at", S("2026-12-08T09:10:00+00:00")); return p }, false},
		{"actor not a did:key", func(p canonical.Value) canonical.Value { p.Set("actor", S("did:web:example.com")); return p }, false},
		{"negotiation_id not a hashref", func(p canonical.Value) canonical.Value { p.Set("negotiation_id", S("x")); return p }, false},
		{"wrong type", func(p canonical.Value) canonical.Value { p.Set("type", S(negotiation.TypeNegotiation)); return p }, false},
		{"invite member in a reject", func(p canonical.Value) canonical.Value { p.Set("invite", S(h)); return p }, false},
		{"versions member in a reject", func(p canonical.Value) canonical.Value { p.Set("versions", canonical.Array(S(h), S(h2))); return p }, false},
		{"kind resolve (reserved)", func(p canonical.Value) canonical.Value { p.Set("kind", S(negotiation.KindResolve)); return p }, false},
	} {
		p := tc.mod(ok.Value())
		_, got := checkEvent(negotiation.Sign(p, key("p0")))
		if got != tc.want {
			t.Errorf("%s: checkEvent ok = %v, want %v", tc.name, got, tc.want)
		}
	}
	// declare-conflict: versions is 2–16 hashrefs, strictly ascending; an
	// optional reason of 1–1024 bytes; no body event reference.
	dc := negotiation.Event{NegotiationID: f.nid, Actor: didOf(key("p0")), Kind: negotiation.KindDeclareConflict,
		SignedAt: "2026-12-08T09:10:00Z", Versions: []string{h, h2}}
	refs := func(n int) canonical.Value {
		out := make([]canonical.Value, n)
		for i := range out {
			out[i] = S(fmt.Sprintf("sha256:%064x", i))
		}
		return canonical.Array(out...)
	}
	for _, tc := range []struct {
		name string
		mod  func(p canonical.Value) canonical.Value
		want bool
	}{
		{"valid declaration", func(p canonical.Value) canonical.Value { return p }, true},
		{"with reason", func(p canonical.Value) canonical.Value { p.Set("reason", S(h)); return p }, true},
		{"16 versions", func(p canonical.Value) canonical.Value { p.Set("versions", refs(16)); return p }, true},
		{"17 versions", func(p canonical.Value) canonical.Value { p.Set("versions", refs(17)); return p }, false},
		{"one version", func(p canonical.Value) canonical.Value { p.Set("versions", canonical.Array(S(h))); return p }, false},
		{"unsorted", func(p canonical.Value) canonical.Value { p.Set("versions", canonical.Array(S(h2), S(h))); return p }, false},
		{"duplicate", func(p canonical.Value) canonical.Value { p.Set("versions", canonical.Array(S(h), S(h))); return p }, false},
		{"not a hashref", func(p canonical.Value) canonical.Value { p.Set("versions", canonical.Array(S(h), S("x"))); return p }, false},
		{"not an array", func(p canonical.Value) canonical.Value { p.Set("versions", S(h)); return p }, false},
		{"missing versions", func(p canonical.Value) canonical.Value { p.Delete("versions"); return p }, false},
		{"proposal member", func(p canonical.Value) canonical.Value { p.Set("proposal", S(h)); return p }, false},
		{"reason 1025 bytes", func(p canonical.Value) canonical.Value { p.Set("reason", S(strings.Repeat("r", 1025))); return p }, false},
		{"reason 1024 bytes", func(p canonical.Value) canonical.Value { p.Set("reason", S(strings.Repeat("r", 1024))); return p }, true},
	} {
		p := tc.mod(dc.Value())
		ev, got := checkEvent(negotiation.Sign(p, key("p0")))
		if got != tc.want {
			t.Errorf("declare-conflict %s: checkEvent ok = %v, want %v", tc.name, got, tc.want)
		}
		if got && (len(ev.versions) < 2 || ev.proposal != "") {
			t.Errorf("declare-conflict %s: parsed %+v", tc.name, ev)
		}
	}

	// Envelope: signature syntax.
	env := negotiation.Sign(ok.Value(), key("p0"))
	for _, tc := range []struct{ path, value string }{{"alg", "Ed 25519"}, {"value", "a=b"}, {"key", "did:key:x"}} {
		e := env.Clone()
		s, _ := e.Get("signature")
		s.Set(tc.path, S(tc.value))
		e.Set("signature", s)
		if _, ok := checkEvent(e); ok {
			t.Errorf("signature.%s %q accepted", tc.path, tc.value)
		}
	}
}

// TestCheckGenesisSchema is a table of N1 cases.
func TestCheckGenesisSchema(t *testing.T) {
	base := negotiation.Genesis{Nonce: make([]byte, 16), CreatedAt: "2026-12-08T09:00:00Z", Title: "t",
		Founders: []string{didOf(key("p0"))}}
	h := "sha256:" + strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name string
		mod  func(g *negotiation.Genesis)
		want bool
	}{
		{"minimal", func(g *negotiation.Genesis) {}, true},
		{"64-byte nonce", func(g *negotiation.Genesis) { g.Nonce = make([]byte, 64) }, true},
		{"65-byte nonce", func(g *negotiation.Genesis) { g.Nonce = make([]byte, 65) }, false},
		{"title 257 bytes", func(g *negotiation.Genesis) { g.Title = strings.Repeat("t", 257) }, false},
		{"intent 4096 bytes", func(g *negotiation.Genesis) { g.Intent = strings.Repeat("i", 4096) }, true},
		{"intent 4097 bytes", func(g *negotiation.Genesis) { g.Intent = strings.Repeat("i", 4097) }, false},
		{"origin 16", func(g *negotiation.Genesis) {
			for i := 0; i < 16; i++ {
				g.Origin = append(g.Origin, fmt.Sprintf("sha256:%064x", i))
			}
		}, true},
		{"origin 17", func(g *negotiation.Genesis) {
			for i := 0; i < 17; i++ {
				g.Origin = append(g.Origin, fmt.Sprintf("sha256:%064x", i))
			}
		}, false},
		{"origin duplicate", func(g *negotiation.Genesis) { g.Origin = []string{h, h} }, false},
		{"founders duplicate (N2, not N1)", func(g *negotiation.Genesis) { g.Founders = append(g.Founders, g.Founders[0]) }, true},
		{"policy pattern", func(g *negotiation.Genesis) { g.Policy = "a_b" }, false},
		{"other policy (N5, not N1)", func(g *negotiation.Genesis) { g.Policy = "quorum" }, true},
	} {
		g := base
		tc.mod(&g)
		if _, ok := checkGenesis(g.Value()); ok != tc.want {
			t.Errorf("%s: checkGenesis ok = %v, want %v", tc.name, ok, tc.want)
		}
	}
	if _, ok := checkGenesis(set(base.Value(), "admission", canonical.Object())); ok {
		t.Error("admission without policy accepted")
	}
	if _, ok := checkGenesis(set(base.Value(), "intent", canonical.Null())); ok {
		t.Error("null intent accepted")
	}
}

func set(v canonical.Value, name string, x canonical.Value) canonical.Value {
	c := v.Clone()
	c.Set(name, x)
	return c
}

// checkNegConsistent enforces the RFC-0005 §11.3 table and the §10
// invariants on a result.
func checkNegConsistent(t *testing.T, r NegotiationResult) {
	t.Helper()
	if r.ConflictCheck != "declared" || r.Time != "declared" {
		t.Fatalf("markers: %+v", r)
	}
	computed := r.State != nil
	if (r.Members != nil) != computed || (r.Heads != nil) != computed || (r.Inert != nil) != computed ||
		(r.IgnoredAgreements != nil) != computed || (r.Candidates != nil) != computed || (r.Conflicts != nil) != computed ||
		(r.Identities != nil) != computed || (r.KeyBasis != nil) != computed {
		t.Fatalf("computed fields must be set together: %+v", r)
	}
	checkSnapshots(t, r.Identities, r.KeySnapshots)
	if r.KeyRevocation != KeyRevocationUnsupported && (r.KeyRevocation != KeyRevocationUnchecked || !computed) {
		t.Fatalf("key_revocation: %+v", r)
	}
	switch r.Verdict {
	case Invalid:
		if r.Error == nil || r.NegotiationID != nil || computed {
			t.Fatalf("INVALID shape: %+v", r)
		}
	case Valid:
		if r.Error != nil || r.NegotiationID == nil || !computed {
			t.Fatalf("VALID shape: %+v", r)
		}
	case Indeterminate:
		halted := *r.Error == EUnsupportedSpec || *r.Error == EUnsupportedAdmissionPolicy
		if halted == computed || (!halted && r.NegotiationID == nil) {
			t.Fatalf("INDETERMINATE shape: %+v", r)
		}
	default:
		t.Fatalf("verdict %q", r.Verdict)
	}
	if !computed {
		return
	}
	accepted, open := false, false
	byVID := map[string]Candidate{}
	for _, c := range r.Candidates {
		byVID[c.VersionID] = c
		if len(c.Proposals) == 0 || len(c.Proposers) == 0 {
			t.Fatalf("candidate without proposals: %+v", c)
		}
		if (c.Participants == nil) != (c.Unadmitted == nil) || (c.Participants == nil) != (c.Version == nil) {
			t.Fatalf("participants, unadmitted and version must be null together: %+v", c)
		}
		if c.Result != nil && c.Result.Verdict == Valid &&
			(c.Participants == nil || c.AgreementID == nil || *c.AgreementID != *c.Result.AgreementID) {
			t.Fatalf("VALID inner result, structure differs: %+v", c)
		}
		if (c.Result == nil && c.AgreementID != nil) || (c.AgreementID != nil && c.Version == nil) ||
			(c.AmendsOrigin && c.AgreementID == nil) {
			t.Fatalf("agreement_id inconsistent: %+v", c)
		}
		if c.AgreementID != nil && (*c.Version == 1) != (*c.AgreementID == c.VersionID) {
			t.Fatalf("version and agreement_id inconsistent: %+v", c)
		}
		switch c.Status {
		case StatusAccepted:
			accepted = true
		case StatusPending, StatusUnattributed:
			open = true
		case StatusRejected, StatusWithdrawn:
		default:
			t.Fatalf("status %q", c.Status)
		}
	}
	want := map[[2]bool]string{{false, true}: StateUnderDiscussion, {true, true}: StatePartiallyResolved, {true, false}: StateResolved, {false, false}: StateNoAgreement}[[2]bool{accepted, open}]
	if len(r.Candidates) == 0 {
		want = StateOpen
	}
	if *r.State != want {
		t.Fatalf("state %s, want %s", *r.State, want)
	}
	for i, c := range r.Conflicts {
		if i > 0 && !lessKey(r.Conflicts[i-1].Versions, c.Versions) {
			t.Fatalf("conflicts not sorted element-wise by key: %v, %v", r.Conflicts[i-1].Versions, c.Versions)
		}
		if len(c.Versions) < 2 || len(c.Versions) > 16 || !reflect.DeepEqual(negotiation.SortedIDs(c.Versions), c.Versions) ||
			len(c.Subjects) != len(c.Versions) || len(c.Declarations) == 0 || len(c.DeclaredBy) == 0 ||
			len(c.DeclaredBy) > len(c.Declarations) || !reflect.DeepEqual(negotiation.SortedIDs(c.Declarations), c.Declarations) ||
			!reflect.DeepEqual(negotiation.SortedIDs(c.DeclaredBy), c.DeclaredBy) {
			t.Fatalf("conflict shape: %+v", c)
		}
		nullSubject := false
		for j, s := range c.Subjects {
			if s.VersionID != c.Versions[j] || s.LaterVersions == nil || !reflect.DeepEqual(negotiation.SortedIDs(s.LaterVersions), s.LaterVersions) {
				t.Fatalf("subject shape: %+v", s)
			}
			if s.AgreementID == nil {
				nullSubject = true
			}
		}
		if c.Affected == nil && !nullSubject {
			t.Fatalf("affected null while every subject has an agreement_id: %+v", c)
		}
		if c.Affected != nil && !reflect.DeepEqual(negotiation.SortedIDs(c.Affected), c.Affected) {
			t.Fatalf("affected not sorted: %+v", c)
		}
		resolved := false
		for j, res := range c.Resolutions {
			cand, isCandidate := byVID[res.VersionID]
			if !isCandidate || cand.Participants == nil || (j > 0 && c.Resolutions[j-1].VersionID >= res.VersionID) {
				t.Fatalf("resolution not a candidate in order: %+v", res)
			}
			if (res.MissingAffected == nil) != (c.Affected == nil) || res.MissingInstruments == nil {
				t.Fatalf("resolution shape: %+v", res)
			}
			inForce := cand.Result != nil && cand.Result.Verdict == Valid && *cand.Result.Window == WithinValidity
			if res.Effective != (c.Affected != nil && len(res.MissingAffected) == 0 && len(res.MissingInstruments) == 0 && inForce) {
				t.Fatalf("effective inconsistent: %+v", res)
			}
			resolved = resolved || res.Effective
		}
		if (c.Status == ConflictResolved) != resolved || (c.Status != ConflictResolved && c.Status != ConflictUnresolved) {
			t.Fatalf("conflict status %q", c.Status)
		}
	}
}

// FuzzVerifyNegotiation checks that VerifyNegotiation never panics, is
// deterministic, satisfies the §11.3 table, and that INVALID does not
// depend on the verification time.
func FuzzVerifyNegotiation(f *testing.F) {
	f.Add([]byte(`{"spec":"warded/0.9"}`))
	f.Add([]byte(`{"type":"warded.negotiation-bundle","spec":"warded/0.8","negotiation":{},"events":[],"key_events":[]}`))
	if raw, err := os.ReadFile(filepath.Join(vectorsDir, "index.json")); err == nil {
		var index struct{ Negotiation []string }
		if json.Unmarshal(raw, &index) == nil {
			for _, p := range index.Negotiation {
				if b, err := os.ReadFile(filepath.Join(vectorsDir, p, "negotiation.json")); err == nil && len(b) < 64<<10 {
					f.Add(b)
				}
			}
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := VerifyNegotiation(b, at)
		if err != nil {
			t.Fatalf("unexpected error %v", err)
		}
		checkNegConsistent(t, r)
		r2, _ := VerifyNegotiation(b, at)
		j1, _ := json.Marshal(r)
		j2, _ := json.Marshal(r2)
		if string(j1) != string(j2) {
			t.Fatal("non-deterministic result")
		}
		r3, _ := VerifyNegotiation(b, "9999-12-31T23:59:59Z")
		if (r.Verdict == Invalid) != (r3.Verdict == Invalid) || (r.Verdict == Invalid && *r.Error != *r3.Error) {
			t.Fatalf("INVALID depends on at: %+v vs %+v", r, r3)
		}
	})
}
