// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// record returns the record of event n of c.
func (c *chain) record(n int) Record {
	e := c.events[n]
	return Record{Event: c.ids[n], Nonce: identity.EncodeB64URL(e.Nonce), Key: e.Key, Next: e.Next, Compromised: e.Compromised, Witnesses: e.Witnesses}
}

// snapshot returns the key snapshot of the first n+1 events of c.
func (c *chain) snapshot(n int) Snapshot {
	s := Snapshot{Identity: c.x}
	for i := 0; i <= n; i++ {
		s.Records = append(s.Records, c.record(i))
	}
	return s
}

// branch returns a copy of the first n+1 events of c, to add another
// branch.
func (c *chain) branch(n int, prefix string) *chain {
	return &chain{prefix: prefix, events: append([]Event{}, c.events[:n+1]...), envs: append([]canonical.Value{}, c.envs[:n+1]...),
		ids: append([]string{}, c.ids[:n+1]...), x: c.x}
}

func reservedElement() canonical.Value {
	return canonical.Object(canonical.M("payload", canonical.Object(canonical.M("type", canonical.String("warded.key-event.witness")))))
}

func encodeAll(ss ...Snapshot) [][]byte {
	var out [][]byte
	for _, s := range ss {
		out = append(out, canonical.Encode(s.Value()))
	}
	return out
}

// TestCheckHistory runs every check H1–H6 (RFC-0002 §6.6) at its limit and
// beyond it.
func TestCheckHistory(t *testing.T) {
	a := newChain("hana")
	a.rotate("hana-op-2", a.rot(0, "1", "2"), nil, nil)
	a.rotate("hana-op-3", a.rot(1, "a", "b"), []string{did("hana-op-1")}, nil)
	b := newChain("hugo")
	fork := a.branch(0, "hana-fork")
	fork.prefix = "hana"
	fork.rotate("hana-op-4", fork.rot(0, "2", "3"), nil, nil)
	forged := a.branch(0, "hana")
	forged.rotate("hana-op-9", []string{"mallory-1", "mallory-2"}, nil, nil)
	algX := a.envs[1].Clone()
	sigs, _ := algX.Get("signatures")
	sigs.Elems[0].Set("alg", canonical.String("X"))
	other := func(i int) *chain { return newChain(fmt.Sprintf("other-%d", i)) }
	manyLogs := func(n int) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = logOf(a.envs...)
		}
		return out
	}
	manySnaps := func(n int) [][]byte {
		var out [][]byte
		for i := 0; i < n; i++ {
			out = append(out, encodeAll(other(i).snapshot(0))...)
		}
		return out
	}
	marks := func(n int) []canonical.Value {
		out := make([]canonical.Value, n)
		for i := range out {
			out[i] = reservedElement()
		}
		return out
	}
	volume := func(last int) [][]byte { // 3 events of hana, 765 marks and last-255 more
		return [][]byte{logOf(append(append([]canonical.Value{}, a.envs...), marks(253)...)...), logOf(marks(256)...), logOf(marks(256)...),
			logOf(append(append([]canonical.Value{}, a.envs...), marks(last)...)...)}
	}
	lying := a.snapshot(1)
	lying.Records[1].Key = did("mallory-op")
	shared := b.snapshot(0)
	shared.Records = append(shared.Records, a.record(1))
	resigned := resign(a.events[1].Value(), "hana-rot-1", "hana-rot-3", "hana-op-2")
	L := func(ls ...[]byte) [][]byte { return ls }
	for _, tc := range []struct {
		name string
		h    History
		want string // the failing check, "" when the history passes
	}{
		{"none", History{}, ""},
		{"empty log", History{Logs: L(logOf())}, ""},
		{"16 logs", History{Logs: manyLogs(16)}, ""},
		{"17 logs", History{Logs: manyLogs(17)}, "H1"},
		{"16 snapshots", History{Snapshots: manySnaps(16)}, ""},
		{"17 snapshots", History{Snapshots: manySnaps(17)}, "H1"},
		{"log not JSON", History{Logs: L([]byte("x"))}, "H2"},
		{"not a log", History{Logs: L([]byte(`{"key_events":[]}`))}, "H2"},
		{"257 elements", History{Logs: L(logOf(marks(257)...))}, "H2"},
		{"snapshot not JSON", History{Snapshots: L([]byte("x"))}, "H3"},
		{"snapshot schema", History{Snapshots: L([]byte(`{}`))}, "H3"},
		{"two snapshots of one identity", History{Snapshots: encodeAll(a.snapshot(0), a.snapshot(1))}, "H3"},
		{"the same snapshot twice", History{Snapshots: encodeAll(a.snapshot(0), a.snapshot(0))}, "H3"},
		{"one event in two snapshots", History{Snapshots: encodeAll(a.snapshot(1), shared)}, "H3"},
		{"element schema", History{Logs: L(logOf(canonical.Null()))}, "H4"},
		{"identical copies", History{Logs: L(logOf(a.envs...), logOf(a.envs[1]))}, ""},
		{"identical copies in one log", History{Logs: L(logOf(a.envs[0], a.envs[0]))}, ""},
		{"different copies", History{Logs: L(logOf(a.envs...), logOf(resigned))}, "H4"},
		{"copies that differ by a mark", History{Logs: L(logOf(a.envs...), logOf(algX))}, "H4"},
		{"K1 and K4 marks", History{Logs: L(logOf(a.envs[0], algX, reservedElement(), reservedElement()))}, ""},
		{"768 events", History{Logs: volume(0)}, ""},
		{"769 events", History{Logs: volume(1)}, "H5"},
		{"dangling rotation", History{Logs: L(logOf(a.envs[2]))}, ""},
		{"fork", History{Logs: L(logOf(a.envs...), logOf(fork.envs[1]))}, ""},
		{"fork below a snapshot", History{Logs: L(logOf(fork.envs[1])), Snapshots: encodeAll(a.snapshot(2))}, ""},
		{"unauthorized rotation", History{Logs: L(logOf(forged.envs...))}, "H6"},
		{"unauthorized rotation in two logs", History{Logs: L(logOf(a.envs[0]), logOf(forged.envs[1]))}, "H6"},
		{"unauthorized rotation, dangling", History{Logs: L(logOf(forged.envs[1]))}, ""},
		{"unauthorized rotation after a snapshot", History{Logs: L(logOf(forged.envs[1])), Snapshots: encodeAll(a.snapshot(0))}, "H6"},
		{"snapshot and its log", History{Logs: L(logOf(a.envs...)), Snapshots: encodeAll(a.snapshot(1))}, ""},
		{"lying snapshot alone", History{Snapshots: encodeAll(lying)}, ""},
		{"lying snapshot and its log", History{Logs: L(logOf(a.envs...)), Snapshots: encodeAll(lying)}, "H6"},
	} {
		h, err := CheckHistory(tc.h)
		switch {
		case tc.want == "" && (err != nil || h == nil):
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != "" && (h != nil || !errors.Is(err, ErrInvalidHistory) || !strings.Contains(err.Error(), ": "+tc.want+": ")):
			t.Errorf("%s: want %s, got %v", tc.name, tc.want, err)
		}
	}
}

// material is a pool of key events of three identities with their forks,
// gaps and forgeries, for the randomized tests below.
type material struct {
	envs   []canonical.Value
	snaps  []Snapshot // genuine and forged, several per identity
	actors []string
	keys   []string
}

func newMaterial() material {
	w := wit(2, 86400, "mat-w-1", "mat-w-2", "mat-w-3")
	a := newChain("mat-a")
	a.rotate("mat-a-op-2", a.rot(0, "1", "2"), nil, []string{"sha256:" + strings.Repeat("a", 64)})
	a.rotate("mat-a-op-3", a.rot(1, "a", "b"), []string{did("mat-a-op-1")}, []string{"sha256:" + strings.Repeat("b", 64)})
	a.rotate("mat-a-op-3", a.rot(2, "b", "c"), nil, nil)
	a.rotate("", a.rot(3, "a", "c"), []string{did("mat-a-op-2")}, nil)
	fork := a.branch(1, "mat-a")
	fork.events = append([]Event{}, a.events[:2]...)
	fork.rotate("mat-a-op-7", fork.rot(1, "b", "c"), nil, nil)
	forged := a.branch(1, "mat-a")
	forged.rotate("mat-m-op", []string{"mat-m-1", "mat-m-2"}, []string{did("mat-a-op-1")}, nil)
	b := newWChain("mat-b", w)
	b.rotateW("mat-b-op-2", b.rot(0, "1", "3"), nil)
	b.rotateW("mat-b-op-3", b.rot(1, "a", "c"), wit(1, 3600, "mat-w-4"))
	c := newChain("mat-c")
	c.rotate("mat-a-op-1", c.rot(0, "1", "2"), nil, nil) // an op key shared with mat-a
	// A rotation that claims mat-c but continues mat-a.
	cross := Event{Kind: KindRotation, Identity: c.x, Sequence: 2, Prev: a.ids[1], Nonce: nonce("mat cross"), Key: did("mat-c-op-5")}
	cross.Next = Commit(cross.Nonce, 1, did("mat-c-rot-x"))
	algX := a.envs[3].Clone()
	sigs, _ := algX.Get("signatures")
	sigs.Elems[0].Set("alg", canonical.String("X"))

	m := material{actors: []string{a.x, b.x, c.x}}
	m.envs = append(m.envs, a.envs...)
	m.envs = append(m.envs, fork.envs[2], forged.envs[2], resign(cross.Value(), "mat-c-rot-1", "mat-c-rot-2", "mat-c-op-5"), algX, reservedElement())
	m.envs = append(m.envs, b.envs...)
	m.envs = append(m.envs, c.envs...)
	lieKey, lieNext, lieOrder := a.snapshot(3), a.snapshot(2), a.snapshot(3)
	lieKey.Records = append([]Record{}, lieKey.Records...)
	lieKey.Records[1].Key = did("mat-m-op")
	lieNext.Records[2].Next = Commit(a.events[2].Nonce, 1, did("mat-m-1"))
	lieOrder.Records = []Record{a.record(0), a.record(3), a.record(2), a.record(1)}
	forgedSnap := forged.snapshot(2)
	noWitnesses := b.snapshot(2)
	noWitnesses.Records[2].Witnesses = nil
	m.snaps = []Snapshot{a.snapshot(0), a.snapshot(1), a.snapshot(2), a.snapshot(4), fork.snapshot(2), forgedSnap, lieKey, lieNext, lieOrder,
		b.snapshot(0), b.snapshot(2), noWitnesses, c.snapshot(1)}
	for _, n := range []string{"mat-a-op-1", "mat-a-op-2", "mat-a-op-3", "mat-a-op-7", "mat-m-op", "mat-b-op-1", "mat-b-op-2", "mat-b-op-3", "mat-c-op-1", "mat-c-op-5"} {
		m.keys = append(m.keys, did(n))
	}
	return m
}

// describe renders everything a run reads from a State: the code, the
// notes, every report, witness configuration and set of op keys, KeyState
// for every actor and key of m with three seals, and key_snapshots.
func (m material) describe(st *State) string {
	if st.Code != "" {
		return st.Code
	}
	out := fmt.Sprint(st.Notes, st.Identities())
	reports := st.Reports(m.actors)
	j, _ := json.Marshal(reports)
	out += string(j)
	for _, x := range m.actors {
		w, _ := json.Marshal(st.Witnesses(x))
		out += fmt.Sprint(st.OpKeys(x), string(w), st.conflict[x], st.gap[x])
		for _, k := range m.keys {
			for _, s := range []string{"a", "b", "c"} {
				out += fmt.Sprint(st.KeyState(x, k, func() string { return "sha256:" + strings.Repeat(s, 64) }))
			}
		}
	}
	return out + fmt.Sprint(st.KeySnapshots(reports))
}

// pick returns a random part of the material: own elements, supplied logs
// and at most one key snapshot per identity.
func (m material) pick(rng *rand.Rand, snapshots bool) (own []canonical.Value, h History) {
	logs := make([][]canonical.Value, 1+rng.Intn(3))
	sparse := 6 + rng.Intn(8) // the greater, the fewer elements
	for _, e := range m.envs {
		where := rng.Intn(sparse)
		if where > 5 {
			continue
		}
		if where <= 1 || where == 5 {
			own = append(own, e)
		}
		if where >= 2 && where != 3 {
			l := rng.Intn(len(logs))
			logs[l] = append(logs[l], e)
		}
	}
	rng.Shuffle(len(own), func(a, b int) { own[a], own[b] = own[b], own[a] })
	for _, l := range logs {
		rng.Shuffle(len(l), func(a, b int) { l[a], l[b] = l[b], l[a] })
		h.Logs = append(h.Logs, logOf(l...))
	}
	if snapshots {
		seen := map[string]bool{}
		for _, i := range rng.Perm(len(m.snaps))[:rng.Intn(4)] {
			if s := m.snaps[i]; !seen[s.Identity] {
				seen[s.Identity] = true
				h.Snapshots = append(h.Snapshots, encodeAll(s)...)
			}
		}
	}
	return own, h
}

// unique drops the elements whose bytes occurred before.
func unique(elems []canonical.Value) []canonical.Value {
	var out []canonical.Value
	seen := map[string]bool{}
	for _, e := range elems {
		if k := string(canonical.Encode(e)); !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	return out
}

// ownDuplicate reports whether two own elements have one event_id (K3).
func ownDuplicate(own []canonical.Value) bool {
	seen := map[string]bool{}
	for _, e := range own {
		if p, ok := e.Get("payload"); ok && !isReserved(e) {
			if id := EventID(p); seen[id] {
				return true
			} else {
				seen[id] = true
			}
		}
	}
	return false
}

// TestHistoryRandomized checks, over random divisions of the material:
//   - the history run finds what a run without own elements finds
//     (theorem F of RFC-0002 §5.12: with a history that passes H1–H6, a
//     run fails or marks a conflict only through an own element);
//   - skipping the supplied rotations that H6 checked, and the anchored
//     rotations that would mark nothing new, changes nothing (§6.4): the
//     run finds what K9 as written finds;
//   - without snapshots, supplied events count as own events (E1);
//   - the order of the own elements and of the supplied logs changes
//     nothing but the INVALID code.
func TestHistoryRandomized(t *testing.T) {
	m := newMaterial()
	rng := rand.New(rand.NewSource(7))
	usage, invalid, conflicts, inline := 0, 0, 0, 0
	for i := 0; i < 3000; i++ {
		own, h := m.pick(rng, i%3 > 0)
		checked, err := CheckHistory(h)
		if err != nil {
			usage++
			continue
		}
		if alone := CheckWithHistory(nil, checked); alone.Code != "" || len(alone.conflict) > 0 {
			t.Fatalf("run %d: a history that passes H1–H6 fails alone: %s %v", i, alone.Code, alone.conflict)
		}
		got := CheckWithHistory(own, checked)
		want := m.describe(got)
		plain := &CheckedHistory{snaps: checked.snaps}
		for _, s := range checked.elems {
			s.proven = false
			plain.elems = append(plain.elems, s)
		}
		if again := m.describe(CheckWithHistory(own, plain)); again != want {
			t.Fatalf("run %d: skipping the proven rotations changes the outcome\n%s\n%s", i, want, again)
		}
		if len(got.nodes) > 0 { // no step before K8 failed
			if code, conflicts, _ := literal(got); code != got.Code || code == "" && !reflect.DeepEqual(conflicts, got.conflict) {
				t.Fatalf("run %d: K9 as written gives %q %v, the run %q %v", i, code, conflicts, got.Code, got.conflict)
			}
		}
		if got.Code != "" {
			invalid++
		} else if len(got.conflict) > 0 {
			conflicts++
		}
		if len(h.Snapshots) == 0 && !ownDuplicate(own) {
			// E1. The union: the own elements, then the supplied ones that no
			// own element is a copy of. A supplied element marked at K1 is
			// always kept.
			union := append([]canonical.Value{}, own...)
			for _, l := range h.Logs {
				v, _ := canonical.Parse(l)
				es, _ := checkLog(v)
				union = append(union, es...)
			}
			if n := Check(union).Code; n != EDuplicateKeyEvent {
				if inlined := m.describe(Check(union)); inlined != want {
					t.Fatalf("run %d: supplied and inlined events differ\n%s\n%s", i, want, inlined)
				}
				inline++
			} else if u := unique(union); !ownDuplicate(u) && countReserved(union) == countReserved(u) {
				if inlined := m.describe(Check(u)); inlined != want {
					t.Fatalf("run %d: supplied and inlined events differ\n%s\n%s", i, want, inlined)
				}
				inline++
			}
		}
		if got.Code == "" {
			rng.Shuffle(len(own), func(a, b int) { own[a], own[b] = own[b], own[a] })
			rng.Shuffle(len(h.Logs), func(a, b int) { h.Logs[a], h.Logs[b] = h.Logs[b], h.Logs[a] })
			rng.Shuffle(len(h.Snapshots), func(a, b int) { h.Snapshots[a], h.Snapshots[b] = h.Snapshots[b], h.Snapshots[a] })
			checked, err := CheckHistory(h)
			if err != nil {
				t.Fatalf("run %d: the order of the history changes H1–H6: %v", i, err)
			}
			if again := m.describe(CheckWithHistory(own, checked)); again != want {
				t.Fatalf("run %d: the order changes the outcome\n%s\n%s", i, want, again)
			}
		}
	}
	t.Logf("%d usage errors, %d INVALID, %d with a conflict, %d compared inline", usage, invalid, conflicts, inline)
	if usage < 200 || invalid < 200 || conflicts < 100 || inline < 200 {
		t.Errorf("too few cases of a kind: %d usage errors, %d INVALID, %d with a conflict, %d compared inline", usage, invalid, conflicts, inline)
	}
}

// literal is K9 as RFC-0002 §6.3 writes it, on the key event tree of a run
// that reached it: each rotation of R1 that is an element, in order, none
// skipped. It returns the code of the first failing rotation of R0, or else
// the identities in conflict, those that KC marks included; and the number
// of ancestors read.
func literal(st *State) (code string, conflicts map[string]bool, walked int) {
	conflicts = map[string]bool{}
	for _, s := range st.snaps {
		for _, r := range s.records {
			if n := st.byID[r.id]; !n.record && !sameEvent(n.event, r) {
				conflicts[s.identity] = true
			}
		}
	}
	for _, n := range st.nodes {
		if n.record || n.kind != KindRotation {
			continue
		}
		anc := ancestors(n, len(st.nodes))
		walked += len(anc)
		switch c := chainCheck(n.event, anc); {
		case c == "":
		case n.real:
			return c, nil, walked
		default:
			conflicts[n.identity], conflicts[n.parent.identity] = true, true
		}
	}
	return "", conflicts, walked
}

func countReserved(elems []canonical.Value) int {
	n := 0
	for _, e := range elems {
		if isReserved(e) {
			n++
		}
	}
	return n
}

// TestSnapshotStandsForHistory checks theorem E2 of RFC-0002 §5.12 on the
// chain of the material: with the snapshot of a genuine chain at any event
// and the events after it, every judgement is that of the whole chain,
// except that the seals of summarized rotations count only when those
// rotations are presented.
func TestSnapshotStandsForHistory(t *testing.T) {
	a := newChain("mat-a")
	a.rotate("mat-a-op-2", a.rot(0, "1", "2"), nil, []string{"sha256:" + strings.Repeat("a", 64)})
	a.rotate("mat-a-op-3", a.rot(1, "a", "b"), []string{did("mat-a-op-1")}, []string{"sha256:" + strings.Repeat("b", 64)})
	a.rotate("mat-a-op-3", a.rot(2, "b", "c"), nil, nil)
	a.rotate("", a.rot(3, "a", "c"), []string{did("mat-a-op-2")}, nil)
	m := newMaterial()
	m.actors = []string{a.x}
	whole := m.describe(Check(a.envs))
	whole = whole[:strings.LastIndex(whole, "[")] // without key_snapshots
	for cut := range a.events {
		h, err := CheckHistory(History{Snapshots: encodeAll(a.snapshot(cut))})
		if err != nil {
			t.Fatal(err)
		}
		tail := append([]canonical.Value{}, a.envs[cut+1:]...)
		sealing := append([]canonical.Value{}, tail...)
		for i, e := range a.events[:cut+1] {
			if e.Seals != nil {
				sealing = append(sealing, a.envs[i])
			}
		}
		st := CheckWithHistory(sealing, h)
		if got := m.describe(st); got[:strings.LastIndex(got, "[")] != whole {
			t.Errorf("cut %d with the sealing rotations:\n%s\n%s", cut, got, whole)
		}
		// Without them, an ok(sealed) judgement becomes E_KEY_COMPROMISED and
		// nothing else changes.
		st = CheckWithHistory(tail, h)
		if !reflect.DeepEqual(st.Reports(m.actors), Check(a.envs).Reports(m.actors)) {
			t.Errorf("cut %d: other report", cut)
		}
		for _, k := range m.keys {
			for _, s := range []string{"a", "b", "c"} {
				seal := func() string { return "sha256:" + strings.Repeat(s, 64) }
				want, got := Check(a.envs).KeyState(a.x, k, seal), st.KeyState(a.x, k, seal)
				sealedAt := map[string]int{"a": 1, "b": 2, "c": 99}[s]
				if want.Basis == BasisSealed && sealedAt <= cut {
					want = Judgement{Code: EKeyCompromised}
				}
				if got != want {
					t.Errorf("cut %d, key %s, seal %s: %v, want %v", cut, k, s, got, want)
				}
			}
		}
	}
}

// TestConflictLoop runs K9 on an anchored rotation whose ancestors close a
// loop: a forged snapshot whose records name genuine events in the wrong
// order. The walk over the ancestors must end.
func TestConflictLoop(t *testing.T) {
	a, b := newChain("loop-a"), newChain("loop-b")
	a.rotate("loop-a-op-2", a.rot(0, "1", "2"), nil, nil)
	a.rotate("loop-a-op-3", a.rot(1, "a", "b"), nil, nil)
	s := Snapshot{Identity: a.x, Records: []Record{a.record(0), a.record(2), a.record(1)}}
	h, err := CheckHistory(History{Snapshots: encodeAll(s)})
	if err != nil {
		t.Fatal(err)
	}
	// Rotation 2 covers record 1; its prev is record 2, whose prev is it.
	e := Event{Kind: KindRotation, Identity: b.x, Sequence: 3, Prev: a.ids[2], Nonce: nonce("loop"), Key: did("loop-b-op-2")}
	e.Next = Commit(e.Nonce, 1, did("loop-b-rot-9"))
	cross := resign(e.Value(), "loop-b-op-2", "loop-b-rot-1")
	for _, own := range [][]canonical.Value{{a.envs[2]}, {a.envs[2], cross}, {cross, a.envs[2]}, {a.envs[0], a.envs[1], a.envs[2], cross}} {
		st := CheckWithHistory(own, h)
		if len(own) == 4 { // every event is real: the bundle alone decides
			if st.Code != EKEL {
				t.Errorf("a real rotation of another identity: %q", st.Code)
			}
			continue
		}
		if st.Code != "" || !st.conflict[a.x] || st.conflict[b.x] != (len(own) == 2) {
			t.Errorf("%d elements: code %q, conflicts %v", len(own), st.Code, st.conflict)
		}
		r := st.Report(a.x)
		if r.Tip != nil || r.Sequence != nil || r.Terminal != nil || r.Fork != nil || len(r.Compromised) != 0 || st.Witnesses(a.x) != nil {
			t.Errorf("a report under conflict: %+v", r)
		}
		if j := st.KeyState(a.x, did("loop-a-op-1"), nil); j.Code != EKeySnapshotConflict {
			t.Errorf("KeyState under conflict: %+v", j)
		}
		if !st.InChain(a.x, did("loop-a-op-3")) || st.InChain(a.x, did("loop-b-op-2")) {
			t.Error("InChain under conflict")
		}
	}
}

// TestJoinedSnapshots runs K9 on false key snapshots that elements join into
// one chain: an element covers a record of one snapshot, which it
// contradicts, and descends from a record of another. In any order of the
// elements, the run marks what K9 as written marks, and it stays within the
// bound of RFC-0002 §6.4: its n rotations have at most the ancestors of a
// chain of n rotations over the records of one snapshot.
func TestJoinedSnapshots(t *testing.T) {
	const snapshots, records = 4, 6
	free := func(label string) string {
		return "sha256:" + hex.EncodeToString(append(nonce(label), nonce(label+"'")...))
	}
	// Every event commits to one rotation key, so that a rotation passes
	// clauses 2 and 3 of K9 whatever its parent is.
	rotation := func(x, prev string, seq int64, label string) canonical.Value {
		e := Event{Kind: KindRotation, Identity: x, Sequence: seq, Prev: prev, Nonce: nonce(label), Key: did("join op " + label)}
		e.Next = Commit(e.Nonce, 1, did("join rot"))
		return Sign(e.Value(), key("join rot"), key("join op "+label))
	}
	id := func(e canonical.Value) string {
		p, _ := e.Get("payload")
		return EventID(p)
	}
	var roots []*chain
	for i := 0; i <= snapshots; i++ {
		roots = append(roots, newChain(fmt.Sprintf("join-%d", i)))
	}
	z := roots[snapshots].x // an identity without a snapshot
	// falsely returns the snapshot of identity i whose records name the
	// given events after its inception, or any event for "".
	falsely := func(i int, events []string) Snapshot {
		s := Snapshot{Identity: roots[i].x, Records: []Record{roots[i].record(0)}}
		for j, ev := range events {
			label := fmt.Sprintf("join record %d %d", i, j+1)
			if ev == "" {
				ev = free(label)
			}
			n := nonce(label)
			s.Records = append(s.Records, Record{Event: ev, Nonce: identity.EncodeB64URL(n), Key: did("join op " + label), Next: Commit(n, 1, did("join rot"))})
		}
		return s
	}
	// within runs K9 on own and h and compares it with K9 as written. It
	// reports whether the latter exceeds the bound.
	within := func(name string, own []canonical.Value, h *CheckedHistory) (exceeds bool) {
		t.Helper()
		st := CheckWithHistory(own, h)
		code, conflicts, walked := literal(st)
		if code != st.Code || code == "" && !reflect.DeepEqual(conflicts, st.conflict) {
			t.Fatalf("%s: K9 as written gives %q %v, the run %q %v", name, code, conflicts, st.Code, st.conflict)
		}
		longest, bound := 0, 0
		for _, s := range h.snaps {
			longest = max(longest, len(s.records))
		}
		for i := range own {
			bound += longest + i
		}
		for i := range h.elems {
			bound += longest + len(own) + i
		}
		if st.walked > bound {
			t.Fatalf("%s: K9 reads %d ancestors, more than %d", name, st.walked, bound)
		}
		return walked > bound
	}

	// One chain through all the records: rotation i continues the snapshot
	// i-1 and is what the second record of the snapshot i names. Rotations of
	// z then descend from the last snapshot.
	var snaps []Snapshot
	var own, tail []canonical.Value
	prev := ""
	for i := 0; i < snapshots; i++ {
		events := make([]string, records-1)
		if i > 0 {
			own = append(own, rotation(roots[i-1].x, prev, records, fmt.Sprintf("bridge %d", i)))
			events[0] = id(own[i-1])
		}
		snaps = append(snaps, falsely(i, events))
		prev = snaps[i].Records[records-1].Event
	}
	for i := int64(0); i < 8; i++ {
		tail = append(tail, rotation(z, prev, records+i, fmt.Sprintf("tail %d", i)))
		prev = id(tail[i])
	}
	h, err := CheckHistory(History{Snapshots: encodeAll(snaps...)})
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(11))
	all := append(append([]canonical.Value{}, own...), tail...)
	for i := 0; i < 20; i++ {
		if !within(fmt.Sprintf("one chain, order %d", i), all, h) {
			t.Fatal("K9 as written stays within the bound: the test shows nothing")
		}
		if i == 0 {
			slices.Reverse(all) // the rotation that leaves the last snapshot comes last
		} else {
			rng.Shuffle(len(all), func(a, b int) { all[a], all[b] = all[b], all[a] })
		}
	}
	// The end of the chain is supplied, and dangling there.
	h, err = CheckHistory(History{Snapshots: encodeAll(snaps...), Logs: [][]byte{logOf(tail[1:]...)}})
	if err != nil {
		t.Fatal(err)
	}
	if !within("supplied end", append(append([]canonical.Value{}, own...), tail[0]), h) {
		t.Error("supplied end: K9 as written stays within the bound")
	}

	// Random trees: each rotation descends from any event and mostly passes
	// clause 1, and the snapshots name some of the rotations.
	exceeding, invalid := 0, 0
	for run := 0; run < 250; run++ {
		type at struct {
			x   string
			id  string
			seq int64
		}
		var parents []at
		names := make([][]string, snapshots)
		var holes [][2]int
		for i := range names {
			names[i] = make([]string, 1+rng.Intn(records-1))
			for j := range names[i] {
				if rng.Intn(3) == 0 {
					holes = append(holes, [2]int{i, j})
				} else {
					names[i][j] = free(fmt.Sprintf("run %d record %d %d", run, i, j))
					parents = append(parents, at{roots[i].x, names[i][j], int64(j + 1)})
				}
			}
		}
		all = all[:0]
		if rng.Intn(4) == 0 { // an inception, so that some rotations are of R0
			i := rng.Intn(len(roots))
			all = append(all, roots[i].envs[0])
			parents = append(parents, at{roots[i].x, roots[i].ids[0], 0})
		}
		for i := 3 + rng.Intn(8); i > 0 && len(parents) > 0; i-- {
			p := parents[max(rng.Intn(len(parents)), rng.Intn(len(parents)))]
			e := at{p.x, "", p.seq + 1}
			if rng.Intn(4) == 0 {
				e.x = roots[rng.Intn(len(roots))].x
			}
			if rng.Intn(8) == 0 {
				e.seq += int64(rng.Intn(3))
			}
			r := rotation(e.x, p.id, e.seq, fmt.Sprintf("run %d rotation %d", run, i))
			e.id = id(r)
			all, parents = append(all, r), append(parents, e)
			if len(holes) > 0 && rng.Intn(2) == 0 {
				names[holes[0][0]][holes[0][1]] = e.id
				holes = holes[1:]
			}
		}
		snaps = snaps[:0]
		for i := range names {
			snaps = append(snaps, falsely(i, names[i]))
		}
		h, err := CheckHistory(History{Snapshots: encodeAll(snaps...)})
		if err != nil {
			t.Fatal(err)
		}
		rng.Shuffle(len(all), func(a, b int) { all[a], all[b] = all[b], all[a] })
		if within(fmt.Sprintf("run %d", run), all, h) {
			exceeding++
		}
		if CheckWithHistory(all, h).Code != "" {
			invalid++
		}
	}
	t.Logf("K9 as written exceeds the bound in %d random trees; %d are INVALID", exceeding, invalid)
	if exceeding < 10 || invalid < 10 {
		t.Errorf("too few cases of a kind: %d beyond the bound, %d INVALID", exceeding, invalid)
	}
}
