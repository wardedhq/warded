// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

func key(name string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("keylog test key: " + name))
	return ed25519.NewKeyFromSeed(s[:])
}

func did(name string) string { return identity.EncodeDIDKey(key(name).Public().(ed25519.PublicKey)) }

func nonce(label string) []byte {
	s := sha256.Sum256([]byte("keylog test nonce: " + label))
	return s[:16]
}

// chain builds an identity: an inception by op-1 committing to rot-1..3
// (threshold 2), and rotations, each signed by two rotation keys of its
// parent and its new op key, committing to fresh rotation keys.
type chain struct {
	prefix string
	events []Event
	envs   []canonical.Value
	ids    []string
	x      string
}

func newChain(prefix string) *chain {
	c := &chain{prefix: prefix}
	e := Event{Kind: KindInception, Nonce: nonce(prefix + " inception"), Key: did(prefix + "-op-1")}
	e.Next = Commit(e.Nonce, 2, did(prefix+"-rot-1"), did(prefix+"-rot-2"), did(prefix+"-rot-3"))
	p := e.Value()
	c.events = append(c.events, e)
	c.envs = append(c.envs, Sign(p, key(prefix+"-op-1")))
	c.ids = append(c.ids, EventID(p))
	c.x = Identity(p)
	return c
}

// rotate appends rotation n (1-based) with op key opName ("" for a
// terminal rotation), signed by the rotation keys of generation n named by
// signers, and returns its payload.
func (c *chain) rotate(opName string, signers []string, compromised []string, seals []string) canonical.Value {
	n := len(c.events)
	e := Event{Kind: KindRotation, Identity: c.x, Sequence: int64(n), Prev: c.ids[n-1],
		Nonce: nonce(c.prefix + " rotation " + string(rune('0'+n))), Compromised: compromised, Seals: seals}
	var sks []ed25519.PrivateKey
	for _, s := range signers {
		sks = append(sks, key(s))
	}
	if opName != "" {
		e.Key = did(opName)
		g := string(rune('0' + n + 1))
		e.Next = Commit(e.Nonce, 2, did(c.prefix+"-rot-"+g+"a"), did(c.prefix+"-rot-"+g+"b"), did(c.prefix+"-rot-"+g+"c"))
		sks = append(sks, key(opName))
	}
	p := e.Value()
	c.events = append(c.events, e)
	c.envs = append(c.envs, Sign(p, sks...))
	c.ids = append(c.ids, EventID(p))
	return p
}

// rot returns the names of the rotation keys committed by event n.
func (c *chain) rot(n int, which ...string) []string {
	var out []string
	for _, w := range which {
		if n == 0 {
			out = append(out, c.prefix+"-rot-"+w)
		} else {
			out = append(out, c.prefix+"-rot-"+string(rune('0'+n+1))+w)
		}
	}
	return out
}

func TestConstructions(t *testing.T) {
	c := newChain("alice")
	p, _ := c.envs[0].Get("payload")
	// event_id = hashref("warded/v1/key-event-id", payload).
	sum := sha256.Sum256(append([]byte("warded/v1/key-event-id\x00"), canonical.Encode(p)...))
	if EventID(p) != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatal("event_id")
	}
	if Identity(p) != "did:warded:"+hex.EncodeToString(sum[:]) || !identity.IsDIDWarded(Identity(p)) {
		t.Fatalf("identity %s", Identity(p))
	}
	// nextdigest over {"key": k, "nonce": E.nonce}.
	n := identity.EncodeB64URL(nonce("alice inception"))
	sum = sha256.Sum256([]byte(`warded/v1/next-key` + "\x00" + `{"key":"` + did("alice-rot-1") + `","nonce":"` + n + `"}`))
	if NextDigest(did("alice-rot-1"), n) != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatal("nextdigest")
	}
	// The same rotation key in two events gives unrelated digests.
	if NextDigest(did("alice-rot-1"), n) == NextDigest(did("alice-rot-1"), identity.EncodeB64URL(nonce("other"))) {
		t.Fatal("nextdigest is not salted")
	}
	// seal over {"tag": T, "payload": P}.
	sum = sha256.Sum256(append([]byte("warded/v1/statement-seal\x00"), []byte(`{"payload":{"a":1},"tag":"warded/v1/consent"}`)...))
	if Seal("warded/v1/consent", canonical.Object(canonical.M("a", canonical.Int(1)))) != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatal("seal")
	}
	// No spec member, members in the order of RFC-0002 §5.4.
	if _, ok := p.Get("spec"); ok {
		t.Fatal("a key event carries no spec")
	}
	var names []string
	for _, m := range c.rotate("alice-op-2", c.rot(0, "1", "2"), []string{did("alice-op-1")}, []string{EventID(p)}).Members {
		names = append(names, m.Name)
	}
	if strings.Join(names, ",") != "type,kind,identity,sequence,prev,nonce,key,next,compromised,seals" {
		t.Fatalf("member order %v", names)
	}
	// Signatures are strictly ascending by key.
	sigs, _ := c.envs[1].Get("signatures")
	for i := 1; i < len(sigs.Elems); i++ {
		a, _ := sigs.Elems[i-1].Get("key")
		b, _ := sigs.Elems[i].Get("key")
		if a.Str >= b.Str {
			t.Fatal("signatures not ascending")
		}
	}
}

func logOf(envs ...canonical.Value) []byte { return canonical.Encode(Log(envs...)) }

func expect(t *testing.T, name string, data []byte, verdict, code string) Result {
	t.Helper()
	r := VerifyKeyEvents(data)
	got := ""
	if r.Error != nil {
		got = *r.Error
	}
	if r.Verdict != verdict || got != code {
		b, _ := json.Marshal(r)
		t.Fatalf("%s: got %s, want %s %s", name, b, verdict, code)
	}
	if (r.Identities == nil) != (verdict == Invalid) {
		t.Fatalf("%s: identities %v", name, r.Identities)
	}
	return r
}

func TestVerifyKeyEventsValidChain(t *testing.T) {
	c := newChain("alice")
	expect(t, "empty", logOf(), Valid, "")
	r := expect(t, "inception", logOf(c.envs[0]), Valid, "")
	if len(r.Identities) != 1 || r.Identities[0].Identity != c.x || *r.Identities[0].Sequence != 0 ||
		*r.Identities[0].Tip != c.ids[0] || *r.Identities[0].Terminal || r.Identities[0].Fork != nil {
		t.Fatalf("%+v", r.Identities)
	}
	c.rotate("alice-op-2", c.rot(0, "1", "2"), nil, nil)
	c.rotate("alice-op-3", c.rot(1, "a", "c"), []string{did("alice-op-1")}, nil)
	c.rotate("", c.rot(2, "b", "c"), nil, nil)
	r = expect(t, "chain", logOf(c.envs...), Valid, "")
	rep := r.Identities[0]
	if *rep.Sequence != 3 || !*rep.Terminal || *rep.Tip != c.ids[3] || len(rep.Compromised) != 1 || rep.Compromised[0] != did("alice-op-1") {
		t.Fatalf("%+v", rep)
	}
	// Order does not matter.
	expect(t, "reversed", logOf(c.envs[3], c.envs[2], c.envs[1], c.envs[0]), Valid, "")
	// Missing parent: E_KEL_MISSING, the identity still reported.
	r = expect(t, "gap", logOf(c.envs[0], c.envs[2]), Indeterminate, EKELMissing)
	if len(r.Identities) != 1 || *r.Identities[0].Sequence != 0 {
		t.Fatalf("%+v", r.Identities)
	}
	// No inception: E_KEL_MISSING, nothing reported.
	if r = expect(t, "no inception", logOf(c.envs[1]), Indeterminate, EKELMissing); len(r.Identities) != 0 {
		t.Fatal("dangling only")
	}
	// Duplicate: E_DUPLICATE_KEY_EVENT.
	expect(t, "duplicate", logOf(c.envs[0], c.envs[0]), Invalid, EDuplicateKeyEvent)
	// A successor of the terminal rotation is E_KEL (K9 clause 1).
	e := Event{Kind: KindRotation, Identity: c.x, Sequence: 4, Prev: c.ids[3], Nonce: nonce("after"), Key: did("alice-op-4")}
	e.Next = Commit(e.Nonce, 1, did("alice-rot-x"))
	expect(t, "after terminal", logOf(append(c.envs, Sign(e.Value(), key("alice-rot-4b"), key("alice-op-4")))...), Invalid, EKEL)
}

func TestSignerRules(t *testing.T) {
	c := newChain("bob")
	inc := c.envs[0]
	cases := []struct {
		name    string
		op      string
		signers []string
		want    string
	}{
		{"two of three", "bob-op-2", c.rot(0, "1", "2"), ""},
		{"all three", "bob-op-2", c.rot(0, "1", "2", "3"), ""},
		{"below threshold", "bob-op-2", c.rot(0, "1"), EKELAuthority},
		{"extra signer", "bob-op-2", append(c.rot(0, "1", "2"), "mallory"), EKELAuthority},
		{"new op key among revealed", "bob-rot-3", c.rot(0, "1", "2"), EKELAuthority},
		{"keeps op key", "bob-op-1", c.rot(0, "1", "2"), ""},
		{"terminal", "", c.rot(0, "2", "3"), ""},
	}
	for _, tc := range cases {
		c2 := newChain("bob")
		c2.rotate(tc.op, tc.signers, nil, nil)
		if tc.want == "" {
			expect(t, tc.name, logOf(inc, c2.envs[1]), Valid, "")
		} else {
			expect(t, tc.name, logOf(inc, c2.envs[1]), Invalid, tc.want)
		}
	}
	// The new op key must sign.
	e := Event{Kind: KindRotation, Identity: c.x, Sequence: 1, Prev: c.ids[0], Nonce: nonce("x"), Key: did("bob-op-2")}
	e.Next = Commit(e.Nonce, 1, did("bob-rot-x"))
	expect(t, "op key not signing", logOf(inc, Sign(e.Value(), key("bob-rot-1"), key("bob-rot-2"))), Invalid, EKELAuthority)
	// Self-commitment at inception: E_KEL (K7).
	i := Event{Kind: KindInception, Nonce: nonce("self"), Key: did("bob-op-1")}
	i.Next = Commit(i.Nonce, 1, did("bob-op-1"), did("bob-rot-1"))
	expect(t, "self-commitment", logOf(Sign(i.Value(), key("bob-op-1"))), Invalid, EKEL)
	// An inception signed by another key too: E_KEL_AUTHORITY (K7).
	expect(t, "inception two signers", logOf(Sign(c.events[0].Value(), key("bob-op-1"), key("bob-rot-1"))), Invalid, EKELAuthority)
}

// TestNoPromotion checks the last condition of K9 clause 3 (RFC-0002
// §5.7, no promotion): a new op key that an ancestor committed as a
// rotation key, revealed or not, the inception included, is E_KEL; one
// that the parent committed is E_KEL_AUTHORITY at clause 2 (rule 2: it
// signs, so it is revealed); a key committed on another branch is not an
// ancestor's commitment.
func TestNoPromotion(t *testing.T) {
	// Inception: ivy-rot-1..3; rotation 1, signed by ivy-rot-1 and
	// ivy-rot-2: ivy-rot-2a..2c; rotation 2, signed by ivy-rot-2a and
	// ivy-rot-2b: ivy-rot-3a..3c. ivy-rot-3 and ivy-rot-2c are never
	// revealed.
	base := func() *chain {
		c := newChain("ivy")
		c.rotate("ivy-op-2", c.rot(0, "1", "2"), nil, nil)
		c.rotate("ivy-op-3", c.rot(1, "a", "b"), nil, nil)
		return c
	}
	for _, tc := range []struct{ name, op, want string }{
		{"fresh op key", "ivy-op-4", ""},
		{"inception, revealed", "ivy-rot-1", EKEL},
		{"inception, never revealed", "ivy-rot-3", EKEL},
		{"rotation 1, revealed", "ivy-rot-2a", EKEL},
		{"rotation 1, never revealed", "ivy-rot-2c", EKEL},
		{"parent", "ivy-rot-3c", EKELAuthority},
	} {
		c := base()
		c.rotate(tc.op, c.rot(2, "a", "b"), nil, nil)
		if tc.want == "" {
			expect(t, tc.name, logOf(c.envs...), Valid, "")
			continue
		}
		expect(t, tc.name, logOf(c.envs...), Invalid, tc.want)
		// K9 follows array order; the promotion is the only failing
		// rotation, so the code does not depend on the order.
		expect(t, tc.name+", reversed", logOf(c.envs[3], c.envs[2], c.envs[1], c.envs[0]), Invalid, tc.want)
	}
	// A branch rotation 1 committing to ivy-op-4 as a rotation key: ivy-op-4
	// as the op key of rotation 3 of the other branch is not a promotion.
	c := base()
	c.rotate("ivy-op-4", c.rot(2, "a", "b"), nil, nil)
	e := Event{Kind: KindRotation, Identity: c.x, Sequence: 1, Prev: c.ids[0], Nonce: nonce("ivy branch"), Key: did("ivy-op-9")}
	e.Next = Commit(e.Nonce, 1, did("ivy-op-4"))
	branch := Sign(e.Value(), key("ivy-rot-2"), key("ivy-rot-3"), key("ivy-op-9"))
	expect(t, "other branch", logOf(append(c.envs, branch)...), Indeterminate, EKELDuplicity)
}

func TestKeyStateRules(t *testing.T) {
	c := newChain("carol")
	c.rotate("carol-op-2", c.rot(0, "1", "2"), nil, nil)
	sealed := Seal("warded/v1/consent", canonical.Object(canonical.M("n", canonical.Int(1))))
	c.rotate("carol-op-3", c.rot(1, "a", "b"), []string{did("carol-op-1")}, []string{sealed})
	st := Check(c.envs)
	if st.Code != "" || len(st.Notes) != 0 {
		t.Fatalf("check: %+v", st)
	}
	seal := func(s string) func() string { return func() string { return s } }
	for _, tc := range []struct {
		x, k, s string
		want    Judgement
	}{
		{c.x, did("carol-op-3"), "", Judgement{Basis: BasisCurrent}},
		{c.x, did("carol-op-2"), "", Judgement{Basis: BasisSuperseded}},
		{c.x, did("carol-op-1"), "", Judgement{Code: EKeyCompromised}},
		{c.x, did("carol-op-1"), sealed, Judgement{Basis: BasisSealed}},
		{c.x, did("mallory"), "", Judgement{Code: EKeyUnknown}},
		{"did:warded:" + strings.Repeat("0", 64), did("carol-op-1"), "", Judgement{Code: EKELMissing}},
	} {
		if got := st.KeyState(tc.x, tc.k, seal(tc.s)); got != tc.want {
			t.Errorf("KeyState(%s, %s): %+v, want %+v", tc.x[:20], tc.k[:20], got, tc.want)
		}
	}
	if !st.InChain(c.x, did("carol-op-1")) || st.InChain(c.x, did("mallory")) {
		t.Fatal("InChain")
	}
	// A fork at 1: two rotations of the inception.
	f := newChain("dave")
	a := f.rotate("dave-op-2", f.rot(0, "1", "2"), nil, nil)
	_ = a
	g := newChain("dave")
	g.rotate("dave-op-9", g.rot(0, "2", "3"), nil, nil)
	st = Check([]canonical.Value{f.envs[0], f.envs[1], g.envs[1]})
	if st.Code != "" || !st.HasFork() {
		t.Fatalf("fork: %+v", st)
	}
	if got := st.KeyState(f.x, did("dave-op-1"), seal("")); got.Basis != BasisSuperseded {
		t.Fatalf("pre-fork key: %+v", got)
	}
	if got := st.KeyState(f.x, did("dave-op-9"), seal("")); got.Code != EKELDuplicity {
		t.Fatalf("branch key: %+v", got)
	}
	rep := st.Report(f.x)
	if *rep.Fork != 1 || *rep.Sequence != 0 || *rep.Tip != f.ids[0] {
		t.Fatalf("report: %+v", rep)
	}
	r := VerifyKeyEvents(logOf(f.envs[0], f.envs[1], g.envs[1]))
	if r.Verdict != Indeterminate || *r.Error != EKELDuplicity {
		t.Fatalf("%+v", r)
	}
}

func TestSchemaAndNotes(t *testing.T) {
	c := newChain("erin")
	reserved := canonical.Object(canonical.M("payload", canonical.Object(canonical.M("type", canonical.String("warded.key-event.witness")))))
	expect(t, "reserved", logOf(reserved, c.envs[0]), Indeterminate, EUnsupportedKeyEvent)
	// A K4 element and a K1 element: K1 first, whatever the order.
	p, _ := c.envs[0].Get("payload")
	x := Envelope(p, Signature{Alg: "X", Key: did("erin-op-1"), Value: "AA"})
	expect(t, "x then reserved", logOf(x, reserved), Indeterminate, EUnsupportedKeyEvent)
	expect(t, "reserved then x", logOf(reserved, x), Indeterminate, EUnsupportedKeyEvent)
	expect(t, "x only", logOf(x), Indeterminate, EUnsupportedAlg)
	for name, data := range map[string]string{
		"not an object":   `[]`,
		"spec member":     `{"type":"warded.key-event-log","spec":"warded/0.6","key_events":[]}`,
		"other type":      `{"type":"warded.bundle","key_events":[]}`,
		"no key_events":   `{"type":"warded.key-event-log"}`,
		"not an array":    `{"type":"warded.key-event-log","key_events":{}}`,
		"element string":  `{"type":"warded.key-event-log","key_events":["x"]}`,
		"empty suffix":    `{"type":"warded.key-event-log","key_events":[{"payload":{"type":"warded.key-event."}}]}`,
		"uppercase":       `{"type":"warded.key-event-log","key_events":[{"payload":{"type":"warded.key-event.Witness"}}]}`,
		"log type inside": `{"type":"warded.key-event-log","key_events":[{"payload":{"type":"warded.key-event-log"}}]}`,
		"33-char suffix":  `{"type":"warded.key-event-log","key_events":[{"payload":{"type":"warded.key-event.` + strings.Repeat("a", 33) + `"}}]}`,
	} {
		expect(t, name, []byte(data), Invalid, ESchema)
	}
	expect(t, "32-char suffix", []byte(`{"type":"warded.key-event-log","key_events":[{"payload":{"type":"warded.key-event.`+strings.Repeat("a", 32)+`"}}]}`), Indeterminate, EUnsupportedKeyEvent)
	expect(t, "json", []byte(`{`), Invalid, canonical.EJSON)
	expect(t, "duplicate member", []byte(`{"type":"warded.key-event-log","type":"warded.key-event-log","key_events":[]}`), Invalid, canonical.EDuplicateKey)
}

func TestMerge(t *testing.T) {
	c := newChain("fay")
	c.rotate("fay-op-2", c.rot(0, "1", "2"), nil, nil)
	p, _ := c.envs[1].Get("payload")
	// Another copy of rotation 1, signed by another pair of rotation keys.
	other := Sign(p, key("fay-rot-2"), key("fay-rot-3"), key("fay-op-2"))
	// A copy with a forged signature, and one signed by a stranger too.
	fs := []Signature{SignWith(p, key("fay-rot-1")), SignWith(canonical.Object(), key("fay-rot-2")), SignWith(p, key("fay-op-2"))}
	sort.Slice(fs, func(i, j int) bool { return fs[i].Key < fs[j].Key })
	forged := Envelope(p, fs...)
	stranger := Sign(p, key("fay-rot-1"), key("fay-rot-2"), key("fay-op-2"), key("mallory"))
	m := Merge([]canonical.Value{c.envs[0], forged, stranger, other, c.envs[1], c.envs[0]})
	if len(m) != 2 || string(canonical.Encode(m[0])) != string(canonical.Encode(c.envs[0])) ||
		string(canonical.Encode(m[1])) != string(canonical.Encode(other)) {
		t.Fatalf("merge kept %s", canonical.Encode(canonical.Array(m...)))
	}
	expect(t, "merged", logOf(m...), Valid, "")
	// Without the parent, the first copy passing K1–K7 is kept.
	if m := Merge([]canonical.Value{forged, stranger, other}); len(m) != 1 || string(canonical.Encode(m[0])) != string(canonical.Encode(stranger)) {
		t.Fatal("merge without parent")
	}
	// Non-key-event elements are kept once each.
	reserved := canonical.Object(canonical.M("payload", canonical.Object(canonical.M("type", canonical.String("warded.key-event.witness")))))
	if m := Merge([]canonical.Value{reserved, reserved, canonical.Int(1)}); len(m) != 2 {
		t.Fatal("merge of other elements")
	}
}

func TestEventIdentity(t *testing.T) {
	c := newChain("hal")
	c.rotate("hal-op-2", c.rot(0, "1", "2"), nil, nil)
	for i, e := range c.envs {
		if x, ok := EventIdentity(e); !ok || x != c.x {
			t.Errorf("event %d: %q %v, want %s", i, x, ok, c.x)
		}
	}
	reserved := canonical.Object(canonical.M("payload", canonical.Object(
		canonical.M("type", canonical.String("warded.key-event.witness")), canonical.M("identity", canonical.String(c.x)))))
	for name, e := range map[string]canonical.Value{
		"reserved type": reserved,
		"not an object": canonical.Int(1),
		"no signatures": canonical.Object(canonical.M("payload", c.events[0].Value())),
	} {
		if x, ok := EventIdentity(e); ok {
			t.Errorf("%s: identity %q", name, x)
		}
	}
}

// FuzzVerifyKeyEvents checks that VerifyKeyEvents never panics, is
// deterministic, and that its result has the shape of RFC-0002 §8.
func FuzzVerifyKeyEvents(f *testing.F) {
	c := newChain("gus")
	c.rotate("gus-op-2", c.rot(0, "1", "2"), nil, nil)
	f.Add(logOf(c.envs...))
	f.Add(logOf(c.envs[1]))
	f.Add([]byte(`{"type":"warded.key-event-log","key_events":[]}`))
	f.Add([]byte(`{"type":"warded.key-event-log","key_events":[{"payload":{"type":"warded.key-event.x"}}]}`))
	for _, v := range readKeyVectors(f) {
		if len(v.log) < 64<<10 {
			f.Add(v.log)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := VerifyKeyEvents(data)
		j1, _ := json.Marshal(r)
		j2, _ := json.Marshal(VerifyKeyEvents(data))
		if string(j1) != string(j2) {
			t.Fatal("non-deterministic result")
		}
		switch r.Verdict {
		case Valid:
			if r.Error != nil || r.Identities == nil {
				t.Fatalf("VALID shape %s", j1)
			}
		case Invalid:
			if r.Error == nil || r.Identities != nil {
				t.Fatalf("INVALID shape %s", j1)
			}
		case Indeterminate:
			switch *r.Error {
			case EUnsupportedKeyEvent, EUnsupportedAlg, EKELMissing, EKELDuplicity:
			default:
				t.Fatalf("INDETERMINATE code %s", j1)
			}
			if r.Identities == nil {
				t.Fatalf("INDETERMINATE shape %s", j1)
			}
		default:
			t.Fatalf("verdict %s", j1)
		}
		for i, rep := range r.Identities {
			if rep.Tip == nil || rep.Compromised == nil || (i > 0 && r.Identities[i-1].Identity >= rep.Identity) {
				t.Fatalf("report %s", j1)
			}
		}
	})
}
