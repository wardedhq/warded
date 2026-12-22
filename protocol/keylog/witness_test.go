// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// wit returns the witnesses member designating the named keys.
func wit(threshold, maxAge int64, names ...string) *Witnesses {
	keys := make([]string, len(names))
	for i, n := range names {
		keys[i] = did(n)
	}
	sortStrings(keys)
	return &Witnesses{Threshold: threshold, Keys: keys, MaxAge: maxAge}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}

// wchain builds a witnessed identity like chain, whose events carry the
// given witnesses (nil for a plain event).
type wchain struct{ *chain }

func newWChain(prefix string, w *Witnesses) *wchain {
	c := &chain{prefix: prefix}
	e := Event{Kind: KindInception, Nonce: nonce(prefix + " inception"), Key: did(prefix + "-op-1"), Witnesses: w}
	e.Next = Commit(e.Nonce, 2, did(prefix+"-rot-1"), did(prefix+"-rot-2"), did(prefix+"-rot-3"))
	p := e.Value()
	c.events = append(c.events, e)
	c.envs = append(c.envs, Sign(p, key(prefix+"-op-1")))
	c.ids = append(c.ids, EventID(p))
	c.x = Identity(p)
	return &wchain{c}
}

// rotateW appends a rotation like chain.rotate, with witnesses w.
func (c *wchain) rotateW(opName string, signers []string, w *Witnesses) canonical.Value {
	n := len(c.events)
	e := Event{Kind: KindRotation, Identity: c.x, Sequence: int64(n), Prev: c.ids[n-1],
		Nonce: nonce(c.prefix + " rotation " + string(rune('0'+n))), Witnesses: w}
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

// resign returns the envelope of payload p signed by the named keys.
func resign(p canonical.Value, names ...string) canonical.Value {
	var sks []ed25519.PrivateKey
	for _, n := range names {
		sks = append(sks, key(n))
	}
	return Sign(p, sks...)
}

func TestWitnessedConstructions(t *testing.T) {
	w := wit(2, 86400, "w-1", "w-2", "w-3")
	c := newWChain("xena", w)
	p, _ := c.envs[0].Get("payload")
	if ty, _ := p.Get("type"); ty.Str != TypeKeyEventWitnessed {
		t.Fatalf("type %s", ty.Str)
	}
	wv, ok := p.Get("witnesses")
	if !ok || string(canonical.Encode(wv)) != `{"keys":["`+w.Keys[0]+`","`+w.Keys[1]+`","`+w.Keys[2]+`"],"max_age":86400,"threshold":2}` {
		t.Fatalf("witnesses %s", canonical.Encode(wv))
	}
	// The same constructions as the plain type: event_id under
	// warded/v1/key-event-id, the identifier derived from it.
	sum := sha256.Sum256(append([]byte("warded/v1/key-event-id\x00"), canonical.Encode(p)...))
	if EventID(p) != "sha256:"+hex.EncodeToString(sum[:]) || c.x != "did:warded:"+hex.EncodeToString(sum[:]) {
		t.Fatal("event_id or identifier")
	}
	// type is inside the hashed payload: the plain twin has another
	// event_id.
	plain := newChain("xena")
	if plain.ids[0] == c.ids[0] {
		t.Fatal("a plain and a witnessed inception share an event_id")
	}
	r := expect(t, "witnessed inception", logOf(c.envs...), Valid, "")
	if len(r.Identities) != 1 || *r.Identities[0].Tip != c.ids[0] {
		t.Fatalf("report %+v", r.Identities)
	}
}

func TestWitnessedSchema(t *testing.T) {
	w := wit(2, 86400, "w-1", "w-2", "w-3")
	base := Event{Kind: KindInception, Nonce: nonce("s inception"), Key: did("s-op-1"), Witnesses: w}
	base.Next = Commit(base.Nonce, 2, did("s-rot-1"), did("s-rot-2"), did("s-rot-3"))
	signed := func(p canonical.Value) []byte { return logOf(Sign(p, key("s-op-1"))) }
	withW := func(m canonical.Value) []byte {
		p := base.Value()
		p.Set("witnesses", m)
		return signed(p)
	}
	S, M, I := canonical.String, canonical.M, canonical.Int
	keysOf := func(names ...string) canonical.Value {
		ks := make([]string, len(names))
		for i, n := range names {
			ks[i] = did(n)
		}
		sortStrings(ks)
		return strArray(ks)
	}
	wobj := func(th int64, keys canonical.Value, maxAge int64) canonical.Value {
		return canonical.Object(M("threshold", I(th)), M("keys", keys), M("max_age", I(maxAge)))
	}
	k3 := keysOf("w-1", "w-2", "w-3")
	expect(t, "valid", signed(base.Value()), Valid, "")
	// The witnessed type without witnesses; witnesses on the plain type.
	p := base.Value()
	p.Delete("witnesses")
	expect(t, "witnessed without witnesses", signed(p), Invalid, ESchema)
	p = base.Value()
	p.Set("type", S(TypeKeyEvent))
	expect(t, "plain with witnesses", signed(p), Invalid, ESchema)
	expect(t, "extra member", withW(canonical.Object(M("threshold", I(2)), M("keys", k3), M("max_age", I(60)), M("x", I(1)))), Invalid, ESchema)
	expect(t, "max_age missing", withW(canonical.Object(M("threshold", I(2)), M("keys", k3))), Invalid, ESchema)
	expect(t, "keys empty", withW(wobj(1, canonical.Array(), 60)), Invalid, ESchema)
	nine := keysOf("w-1", "w-2", "w-3", "w-4", "w-5", "w-6", "w-7", "w-8", "w-9")
	expect(t, "nine keys", withW(wobj(1, nine, 60)), Invalid, ESchema)
	eight := keysOf("w-1", "w-2", "w-3", "w-4", "w-5", "w-6", "w-7", "w-8")
	expect(t, "eight keys", withW(wobj(8, eight, 60)), Valid, "")
	desc := canonical.Array(k3.Elems[2], k3.Elems[1], k3.Elems[0])
	expect(t, "not ascending", withW(wobj(1, desc, 60)), Invalid, ESchema)
	expect(t, "duplicate", withW(wobj(1, canonical.Array(k3.Elems[0], k3.Elems[0]), 60)), Invalid, ESchema)
	expect(t, "did:warded entry", withW(wobj(1, canonical.Array(S("did:warded:"+hex.EncodeToString(make([]byte, 32)))), 60)), Invalid, ESchema)
	expect(t, "threshold 0", withW(wobj(0, k3, 60)), Invalid, ESchema)
	expect(t, "threshold 4", withW(wobj(4, k3, 60)), Invalid, ESchema)
	expect(t, "max_age 59", withW(wobj(2, k3, 59)), Invalid, ESchema)
	expect(t, "max_age 31536001", withW(wobj(2, k3, 31536001)), Invalid, ESchema)
	expect(t, "max_age 60", withW(wobj(2, k3, 60)), Valid, "")
	expect(t, "max_age 31536000", withW(wobj(2, k3, 31536000)), Valid, "")
	// K2: a witness key in the rejected list of RFC-0006 §6.5 (the
	// identity point).
	small := identity.EncodeDIDKey(append([]byte{1}, make([]byte, 31)...))
	ks := []string{did("w-1"), small}
	sortStrings(ks)
	expect(t, "rejected witness key", withW(wobj(1, strArray(ks), 60)), Invalid, EKey)
	// Another reserved value stays noted.
	p = base.Value()
	p.Set("type", S(TypeKeyEvent+".witness"))
	expect(t, ".witness", signed(p), Indeterminate, EUnsupportedKeyEvent)
}

func TestWitnessRoles(t *testing.T) {
	inc := func(label string, w *Witnesses, rots ...string) []byte {
		e := Event{Kind: KindInception, Nonce: nonce(label), Key: did("r-op-1"), Witnesses: w}
		ks := make([]string, len(rots))
		for i, r := range rots {
			ks[i] = did(r)
		}
		e.Next = Commit(e.Nonce, 1, ks...)
		return logOf(Sign(e.Value(), key("r-op-1")))
	}
	// K7: the op key, or a committed rotation key, as a witness.
	expect(t, "witness is the op key", inc("k7a", wit(1, 60, "r-op-1", "w-1"), "r-rot-1"), Invalid, EKEL)
	expect(t, "witness is committed", inc("k7b", wit(1, 60, "r-rot-1", "w-1"), "r-rot-1", "r-rot-2"), Invalid, EKEL)
	expect(t, "distinct roles", inc("k7c", wit(1, 60, "w-1"), "r-rot-1"), Valid, "")

	// K9 clause 4: the new op key, an ancestor's op key, or a key the
	// rotation commits to, as a witness.
	w := wit(2, 86400, "w-1", "w-2", "w-3")
	type tc struct {
		name, op string
		wit      *Witnesses
		want     string
	}
	for _, c := range []tc{
		{"new op key", "q-op-2", wit(1, 60, "q-op-2", "w-1"), EKEL},
		{"ancestor op key", "q-op-2", wit(1, 60, "q-op-1", "w-1"), EKEL},
		{"own commitment", "q-op-2", wit(1, 60, "q-rot-2a", "w-1"), EKEL},
		{"adoption", "q-op-2", w, ""},
	} {
		ch := newChain("q")
		wc := &wchain{ch}
		wc.rotateW(c.op, ch.rot(0, "1", "2"), c.wit)
		if c.want == "" {
			expect(t, c.name, logOf(ch.envs...), Valid, "")
		} else {
			expect(t, c.name, logOf(ch.envs...), Invalid, c.want)
		}
	}
	// A terminal witnessed rotation naming an ancestor's op key.
	ch := newChain("tq")
	(&wchain{ch}).rotateW("", ch.rot(0, "1", "2"), wit(1, 60, "tq-op-1"))
	expect(t, "terminal, ancestor op key", logOf(ch.envs...), Invalid, EKEL)
	// A plain rotation whose op key equals an earlier witness key is
	// valid; a later witnessed rotation listing it again is not.
	wc := newWChain("p", wit(1, 60, "p-w"))
	wc.rotate("p-w", wc.rot(0, "1", "2"), nil, nil)
	expect(t, "plain op key was a witness", logOf(wc.envs...), Valid, "")
	wc.rotateW("p-op-3", wc.rot(1, "a", "b"), wit(1, 60, "p-w"))
	expect(t, "witnessed lists an ancestor op key", logOf(wc.envs...), Invalid, EKEL)
}

func TestWitnessesOfTip(t *testing.T) {
	w := wit(2, 86400, "w-1", "w-2", "w-3")
	w2 := wit(2, 86400, "w-2", "w-3", "w-4")
	// Adoption by a witnessed rotation, change, drop by a plain rotation.
	c := &wchain{newChain("t")}
	st := Check(c.envs)
	if st.Witnesses(c.x) != nil {
		t.Fatal("plain inception is witnessed")
	}
	c.rotateW("t-op-2", c.rot(0, "1", "2"), w)
	st = Check(c.envs)
	if got := st.Witnesses(c.x); got == nil || got.Threshold != 2 || len(got.Keys) != 3 {
		t.Fatalf("adoption: %+v", got)
	}
	c.rotateW("t-op-3", c.rot(1, "a", "b"), w2)
	st = Check(c.envs)
	if got := st.Witnesses(c.x); got == nil || got.Keys[0] != w2.Keys[0] {
		t.Fatal("change")
	}
	c.rotate("t-op-4", c.rot(2, "a", "b"), nil, nil)
	st = Check(c.envs)
	if st.Code != "" || st.Witnesses(c.x) != nil {
		t.Fatal("drop")
	}
	if st.Witnesses("did:warded:"+hex.EncodeToString(make([]byte, 32))) != nil {
		t.Fatal("unknown identity is witnessed")
	}
	// Under a fork, the tip is the last event of the Prefix.
	f := newWChain("f", w)
	f.rotateW("f-op-2", f.rot(0, "1", "2"), nil)
	other := Event{Kind: KindRotation, Identity: f.x, Sequence: 1, Prev: f.ids[0], Nonce: nonce("f other"), Key: did("f-op-9")}
	other.Next = Commit(other.Nonce, 1, did("f-rot-9"))
	envs := append(append([]canonical.Value{}, f.envs...), resign(other.Value(), "f-rot-2", "f-rot-3", "f-op-9"))
	st = Check(envs)
	if st.Code != "" || st.Witnesses(f.x) == nil || !st.HasFork() {
		t.Fatalf("fork: %q", st.Code)
	}
}

// TestForkBelowReadoption checks that the state that a fork starts from
// decides whether the identity is witnessed, not where the fork lies relative
// to the rotation that adopted witnesses (RFC-0002 §6.4, §7.6 Forks): the
// identity drops its witnesses, adopts them again, and is forked at 1.
func TestForkBelowReadoption(t *testing.T) {
	w := wit(1, 86400, "w-1", "w-2")
	for _, tc := range []struct {
		name        string
		inception   *Witnesses
		first, then Freshness
	}{
		{"witnessed inception", w, Freshness{Kind: FreshnessFresh, At: "2026-12-08T11:00:00Z"}, Freshness{Kind: FreshnessStale}},
		{"plain inception", nil, Freshness{Kind: FreshnessUnwitnessed}, Freshness{Kind: FreshnessUnwitnessed}},
	} {
		c := newWChain("ra", tc.inception)
		c.rotateW("ra-op-2", c.rot(0, "1", "2"), nil)
		c.rotateW("ra-op-3", c.rot(1, "a", "b"), w)
		fork := Event{Kind: KindRotation, Identity: c.x, Sequence: 1, Prev: c.ids[0], Nonce: nonce("ra fork"), Key: did("ra-op-9")}
		fork.Next = Commit(fork.Nonce, 1, did("ra-rot-9"))
		st := Check(append(append([]canonical.Value{}, c.envs...), resign(fork.Value(), "ra-rot-2", "ra-rot-3", "ra-op-9")))
		if st.Code != "" || !st.HasFork() {
			t.Fatalf("%s: code %q, fork %t", tc.name, st.Code, st.HasFork())
		}
		if got := st.Witnesses(c.x) != nil; got != (tc.inception != nil) {
			t.Errorf("%s: witnessed %t", tc.name, got)
		}
		cs, _, code := CheckCheckpoints([]canonical.Value{cp(c.x, 0, c.ids[0], "w-1", "2026-12-08T11:00:00Z")})
		if code != "" {
			t.Fatal(code)
		}
		if got := st.KeyFresh(c.x, cs, "2026-12-08T12:00:00Z"); got != tc.first {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.first)
		}
		if got := st.KeyFresh(c.x, cs, "2026-12-10T12:00:00Z"); got != tc.then {
			t.Errorf("%s, two days later: %+v, want %+v", tc.name, got, tc.then)
		}
	}
}

// cp signs a checkpoint of x by the named witness.
func cp(x string, seq int64, head, witness, at string) canonical.Value {
	return SignCheckpoint(NewCheckpoint(x, seq, head, did(witness), at), key(witness))
}

func TestCheckpointSteps(t *testing.T) {
	x := "did:warded:" + hex.EncodeToString(make([]byte, 32))
	head := "sha256:" + hex.EncodeToString(make([]byte, 32))
	good := cp(x, 0, head, "w-1", "2026-12-10T09:00:00Z")
	p, _ := good.Get("payload")
	// checkpoint_id and the signing input.
	sum := sha256.Sum256(append([]byte("warded/v1/witness-checkpoint-id\x00"), canonical.Encode(p)...))
	if CheckpointID(p) != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatal("checkpoint_id")
	}
	if string(canonical.Encode(p)) != `{"head":"`+head+`","identity":"`+x+`","issued_at":"2026-12-10T09:00:00Z","sequence":0,"type":"warded.witness-checkpoint","witness":"`+did("w-1")+`"}` {
		t.Fatalf("payload %s", canonical.Encode(p))
	}
	check := func(name string, want string, elems ...canonical.Value) ([]string, *Checkpoints) {
		t.Helper()
		cs, notes, code := CheckCheckpoints(elems)
		if code != want {
			t.Fatalf("%s: got %q, want %q", name, code, want)
		}
		return notes, cs
	}
	if _, cs := check("good", "", good); len(cs.usable) != 1 {
		t.Fatal("good is not usable")
	}
	mut := func(f func(p *canonical.Value)) canonical.Value {
		q := p.Clone()
		f(&q)
		return SignCheckpoint(q, key("w-1"))
	}
	S, I := canonical.String, canonical.Int
	check("spec member", ESchema, mut(func(q *canonical.Value) { q.Set("spec", S("warded/0.8")) }))
	check("did:key identity", ESchema, mut(func(q *canonical.Value) { q.Set("identity", S(did("w-2"))) }))
	check("did:warded witness", ESchema, mut(func(q *canonical.Value) { q.Set("witness", S(x)) }))
	check("sequence 65536", ESchema, mut(func(q *canonical.Value) { q.Set("sequence", I(65536)) }))
	check("sequence -1", ESchema, mut(func(q *canonical.Value) { q.Set("sequence", I(-1)) }))
	check("bad type", ESchema, mut(func(q *canonical.Value) { q.Set("type", S("warded.witness-checkpoint.x")) }))
	check("bad timestamp", ESchema, mut(func(q *canonical.Value) { q.Set("issued_at", S("2026-12-10T09:00:00.000Z")) }))
	check("missing head", ESchema, mut(func(q *canonical.Value) { q.Delete("head") }))
	check("not an object", ESchema, canonical.Int(1))
	small := identity.EncodeDIDKey(append([]byte{1}, make([]byte, 31)...))
	bad := p.Clone()
	bad.Set("witness", S(small))
	check("small-order witness", EKey, CheckpointEnvelope(bad, Signature{Alg: AlgEd25519, Key: small, Value: "AA"}))
	check("duplicate", EDuplicateCheckpoint, good, good)
	check("signer mismatch", ESignerMismatch, SignCheckpoint(p, key("w-2")))
	sig := func(alg, value string) canonical.Value {
		return CheckpointEnvelope(p, Signature{Alg: alg, Key: did("w-1"), Value: value})
	}
	notes, cs := check("unsupported alg", "", sig("X", "AA"), cp(x, 0, head, "w-2", "2026-12-10T09:00:00Z"))
	if len(notes) != 1 || notes[0] != EUnsupportedAlg || len(cs.usable) != 1 {
		t.Fatalf("CP5: %v", notes)
	}
	check("encoding", ESignatureEncoding, sig(AlgEd25519, "AA"))
	forged := ed25519.Sign(key("w-1"), []byte("other"))
	check("signature", ESignature, sig(AlgEd25519, identity.EncodeB64URL(forged)))
	// Signed under another tag: the revocation status tag.
	m := append([]byte("warded/v1/revocation-status\x00"), canonical.Encode(p)...)
	check("wrong tag", ESignature, sig(AlgEd25519, identity.EncodeB64URL(ed25519.Sign(key("w-1"), m))))
	// The first failing element decides, whatever its step: a forged
	// signature (CP7) first, then an element that fails CP1, and the
	// reverse.
	bySig := sig(AlgEd25519, identity.EncodeB64URL(forged))
	bySchema := mut(func(q *canonical.Value) { q.Set("spec", S("warded/0.8")) })
	check("order, CP7 first", ESignature, bySig, bySchema)
	check("order, CP1 first", ESchema, bySchema, bySig)
	// CP3 compares with every earlier element, usable or not: a duplicate
	// payload whose alg is unsupported fails CP3 before CP5 notes it, and a
	// good element after an unusable one is a duplicate as well.
	check("duplicate, second alg unsupported", EDuplicateCheckpoint, good, sig("X", "AA"))
	check("duplicate, first alg unsupported", EDuplicateCheckpoint, sig("X", "AA"), good)
}

func TestKeyFresh(t *testing.T) {
	w := wit(2, 86400, "w-1", "w-2", "w-3")
	c := newWChain("k", w)
	c.rotateW("k-op-2", c.rot(0, "1", "2"), w)
	st := Check(c.envs)
	if st.Code != "" {
		t.Fatal(st.Code)
	}
	at := "2026-12-10T12:00:00Z"
	tip, parent := c.ids[1], c.ids[0]
	fresh := func(name string, want Freshness, elems ...canonical.Value) {
		t.Helper()
		cs, _, code := CheckCheckpoints(elems)
		if code != "" {
			t.Fatalf("%s: %s", name, code)
		}
		if got := st.KeyFresh(c.x, cs, at); got != want {
			t.Fatalf("%s: got %+v, want %+v", name, got, want)
		}
		// Independent of the order of the checkpoints.
		r := rand.New(rand.NewSource(int64(len(elems))))
		for i := 0; i < 4; i++ {
			perm := append([]canonical.Value{}, elems...)
			r.Shuffle(len(perm), func(a, b int) { perm[a], perm[b] = perm[b], perm[a] })
			cs, _, _ := CheckCheckpoints(perm)
			if got := st.KeyFresh(c.x, cs, at); got != want {
				t.Fatalf("%s permuted: got %+v", name, got)
			}
		}
	}
	stale := Freshness{Kind: FreshnessStale}
	conflict := Freshness{Kind: FreshnessConflict}
	// The worked example of RFC-0002 §7.6.
	example := []canonical.Value{
		cp(c.x, 1, tip, "w-1", "2026-12-10T09:00:00Z"),
		cp(c.x, 1, tip, "w-1", "2026-12-10T11:00:00Z"),
		cp(c.x, 1, tip, "w-2", "2026-12-09T13:00:00Z"),
		cp(c.x, 1, tip, "w-3", "2026-12-09T11:59:59Z"),
	}
	fresh("example", Freshness{Kind: FreshnessFresh, At: "2026-12-09T13:00:00Z"}, example...)
	unknown := "sha256:" + hex.EncodeToString(make([]byte, 32))
	fresh("example plus behind evidence", conflict, append(example, cp(c.x, 2, unknown, "w-3", "2026-12-10T10:00:00Z"))...)
	fresh("none", stale)
	fresh("one", stale, cp(c.x, 1, tip, "w-1", at))
	fresh("same witness twice", stale, cp(c.x, 1, tip, "w-1", at), cp(c.x, 1, tip, "w-1", "2026-12-10T11:00:00Z"))
	fresh("undesignated, unknown head", stale, cp(c.x, 1, tip, "w-1", at), cp(c.x, 2, unknown, "w-4", at))
	fresh("age max_age", Freshness{Kind: FreshnessFresh, At: "2026-12-09T12:00:00Z"},
		cp(c.x, 1, tip, "w-1", at), cp(c.x, 1, tip, "w-2", "2026-12-09T12:00:00Z"))
	fresh("age max_age + 1", stale, cp(c.x, 1, tip, "w-1", at), cp(c.x, 1, tip, "w-2", "2026-12-09T11:59:59Z"))
	fresh("issued at at", Freshness{Kind: FreshnessFresh, At: at}, cp(c.x, 1, tip, "w-1", at), cp(c.x, 1, tip, "w-2", at))
	fresh("after at", stale, cp(c.x, 1, tip, "w-1", at), cp(c.x, 1, tip, "w-2", "2026-12-10T12:00:01Z"))
	fresh("conflict after at is ignored", Freshness{Kind: FreshnessFresh, At: at},
		cp(c.x, 1, tip, "w-1", at), cp(c.x, 1, tip, "w-2", at), cp(c.x, 2, unknown, "w-3", "2026-12-10T12:00:01Z"))
	fresh("parent of the tip", Freshness{Kind: FreshnessFresh, At: "2026-12-10T10:00:00Z"},
		cp(c.x, 0, parent, "w-1", "2026-12-10T10:00:00Z"), cp(c.x, 1, tip, "w-2", at))
	fresh("wrong sequence", conflict, cp(c.x, 1, tip, "w-1", at), cp(c.x, 0, tip, "w-2", at))
	fresh("old conflict", conflict, cp(c.x, 1, tip, "w-1", at), cp(c.x, 1, tip, "w-2", at), cp(c.x, 5, unknown, "w-3", "2020-01-01T00:00:00Z"))
	fresh("another identity", stale, cp(c.x, 1, tip, "w-1", at), cp(newChain("o").x, 0, tip, "w-2", at))
	// Unwitnessed identities, and the codes.
	p := newChain("u")
	if got := Check(p.envs).KeyFresh(p.x, nil, at); got.Kind != FreshnessUnwitnessed || got.Code() != "" {
		t.Fatalf("unwitnessed %+v", got)
	}
	if stale.Code() != EKeyStateStale || conflict.Code() != EKeyStateConflict || (Freshness{Kind: FreshnessFresh}).Code() != "" {
		t.Fatal("codes")
	}
	// Reports: witnessed identities only, in the order given.
	reps := st.Reports([]string{c.x, p.x})
	cs, _, _ := CheckCheckpoints(example)
	got := st.FreshnessReports(reps, func(x string) Freshness { return st.KeyFresh(x, cs, at) })
	j, _ := json.Marshal(got)
	if string(j) != `[{"identity":"`+c.x+`","freshness":"fresh","witnessed_at":"2026-12-09T13:00:00Z"}]` {
		t.Fatalf("reports %s", j)
	}
}

func TestMergeCheckpoints(t *testing.T) {
	x := newChain("m").x
	head := "sha256:" + hex.EncodeToString(make([]byte, 32))
	a := cp(x, 0, head, "w-1", "2026-12-10T09:00:00Z")
	b := cp(x, 0, head, "w-2", "2026-12-10T09:00:00Z")
	p, _ := a.Get("payload")
	forged := CheckpointEnvelope(p, Signature{Alg: AlgEd25519, Key: did("w-1"), Value: identity.EncodeB64URL(ed25519.Sign(key("w-1"), []byte("x")))})
	junk := canonical.Int(7)
	got := MergeCheckpoints([]canonical.Value{forged, b, junk, a, b, junk})
	if len(got) != 3 || string(canonical.Encode(got[0])) != string(canonical.Encode(a)) ||
		string(canonical.Encode(got[1])) != string(canonical.Encode(b)) || got[2].Kind != canonical.KindNumber {
		t.Fatalf("merge %d", len(got))
	}
	if _, _, code := CheckCheckpoints(got[:2]); code != "" {
		t.Fatal(code)
	}
	// Only bad copies: the first is kept.
	if got := MergeCheckpoints([]canonical.Value{forged, forged}); len(got) != 1 {
		t.Fatal("bad copies")
	}
}

// FuzzCheckpoints checks that CP1–CP7 and KeyFresh never panic, are
// deterministic, and that KeyFresh does not depend on the order of the
// checkpoints.
func FuzzCheckpoints(f *testing.F) {
	w := wit(2, 86400, "w-1", "w-2", "w-3")
	c := newWChain("z", w)
	c.rotateW("z-op-2", c.rot(0, "1", "2"), w)
	at := "2026-12-10T12:00:00Z"
	enc := func(elems ...canonical.Value) []byte { return canonical.Encode(canonical.Array(elems...)) }
	f.Add(enc(cp(c.x, 1, c.ids[1], "w-1", at), cp(c.x, 1, c.ids[1], "w-2", "2026-12-09T13:00:00Z")), int64(0))
	f.Add(enc(cp(c.x, 0, c.ids[0], "w-3", at), cp(c.x, 2, c.ids[0], "w-1", at)), int64(3600))
	f.Add([]byte(`[{"payload":{},"signature":{}}]`), int64(-86400))
	st := Check(c.envs)
	f.Fuzz(func(t *testing.T, data []byte, shift int64) {
		v, err := canonical.Parse(data)
		if err != nil || v.Kind != canonical.KindArray {
			return
		}
		when := at
		if shift > -1e9 && shift < 1e9 {
			if s := canonical.Secs(at) + shift; s >= 0 && s <= canonical.Secs("9999-12-31T23:59:59Z") {
				when = formatSecs(s)
				if !canonical.IsTimestamp(when) || canonical.Secs(when) != s {
					t.Fatalf("formatSecs(%d) = %s", s, when)
				}
			}
		}
		cs, notes, code := CheckCheckpoints(v.Elems)
		cs2, notes2, code2 := CheckCheckpoints(v.Elems)
		if code != code2 || len(notes) != len(notes2) {
			t.Fatal("non-deterministic CP steps")
		}
		if code != "" {
			return
		}
		f1, f2 := st.KeyFresh(c.x, cs, when), st.KeyFresh(c.x, cs2, when)
		if f1 != f2 {
			t.Fatal("non-deterministic KeyFresh")
		}
		rev := make([]canonical.Value, len(v.Elems))
		for i, e := range v.Elems {
			rev[len(v.Elems)-1-i] = e
		}
		cs3, _, code3 := CheckCheckpoints(rev)
		if code3 != "" {
			t.Fatalf("reversed order fails with %s", code3)
		}
		if f3 := st.KeyFresh(c.x, cs3, when); f3 != f1 {
			t.Fatalf("KeyFresh depends on order: %+v %+v", f1, f3)
		}
		if f1.Kind == FreshnessFresh && (f1.At > when || !canonical.IsTimestamp(f1.At)) {
			t.Fatalf("fresh(%s) at %s", f1.At, when)
		}
	})
}

// formatSecs is the inverse of canonical.Secs for 0001-01-01 to 9999-12-31.
func formatSecs(s int64) string {
	days, rem := s/86400, s%86400
	// Days since 0001-01-01 to a civil date (proleptic Gregorian).
	y := int64(1)
	for {
		n := int64(365)
		if (y%4 == 0 && y%100 != 0) || y%400 == 0 {
			n = 366
		}
		if days < n {
			break
		}
		days -= n
		y++
	}
	m := 1
	for ; ; m++ {
		n := int64([]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[m-1])
		if m == 2 && ((y%4 == 0 && y%100 != 0) || y%400 == 0) {
			n = 29
		}
		if days < n {
			break
		}
		days -= n
	}
	d := days + 1
	pad := func(v int64, w int) string {
		s := ""
		for i := 0; i < w; i++ {
			s = string(rune('0'+v%10)) + s
			v /= 10
		}
		return s
	}
	return pad(y, 4) + "-" + pad(int64(m), 2) + "-" + pad(d, 2) + "T" + pad(rem/3600, 2) + ":" + pad(rem%3600/60, 2) + ":" + pad(rem%60, 2) + "Z"
}
