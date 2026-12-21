// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"sort"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// event is an element of the presented key events that passed K1 and K2,
// and what later steps compute for it.
type event struct {
	payload     canonical.Value
	kind        string
	identity    string // payload.identity (rotation); Id(e) for an inception is set at K8
	sequence    int64
	prev        string // rotation
	nonce       string
	key         string // "" for a terminal rotation
	threshold   int64  // next.threshold; 0 without next
	digests     []string
	compromised []string
	seals       []string
	witnesses   *Witnesses // a witnessed event (RFC-0002 §5.10); nil for the plain type
	sigs        []Signature

	id       string // event_id (K3)
	resolved bool   // K8
	parent   *event // K9: the resolved event whose event_id is prev
}

// terminal reports whether e is a terminal rotation (no key, no next).
func (e *event) terminal() bool { return e.kind == KindRotation && e.key == "" }

// signedBy reports whether k is the key of a signature of e (k ∈ sigkeys(e)).
func (e *event) signedBy(k string) bool {
	for _, s := range e.sigs {
		if s.Key == k {
			return true
		}
	}
	return false
}

// State is the outcome of steps K1–K9 (RFC-0002 §6) on a list of key
// events, and the derived state of §6.4 when no step failed.
type State struct {
	// Code is the INVALID code of the first failing step, "" when no step
	// failed. The other fields are meaningful only when Code is "".
	Code string
	// Notes are the pending notes of K1 (E_UNSUPPORTED_KEY_EVENT) then K4
	// (E_UNSUPPORTED_ALG), one per marked element, each in array order
	// (RFC-0002 §6.1). The caller appends them to its own notes.
	Notes []string

	resolved []*event            // in array order
	byID     map[string]*event   // resolved events by event_id
	ids      map[string]*idState // E(X) and its terms, per identity X
	gap      map[string]bool     // identities of dangling rotations
}

// idState holds the terms of RFC-0002 §6.4 for one identity X with a
// resolved inception.
type idState struct {
	events      []*event
	fork        int64 // -1 when there is no fork
	tip         *event
	opKeys      map[string]bool
	compromised map[string]bool
	seals       map[string]bool
}

// Check runs K1–K9 on the presented key events elems (RFC-0002 §6), in
// array order, and derives the key state.
func Check(elems []canonical.Value) *State {
	st := &State{byID: map[string]*event{}, ids: map[string]*idState{}, gap: map[string]bool{}}
	var usable []*event
	k1, k4 := 0, 0
	seen := map[string]bool{}
	for _, e := range elems {
		// K1. The witnessed type is checked like the plain type; another
		// reserved key event type is noted; otherwise the schema.
		if isReserved(e) {
			k1++
			continue
		}
		ev, ok := parseEvent(e)
		if !ok {
			st.Code = ESchema
			return st
		}
		// K2. Key validity of key, compromised entries, witness keys,
		// signature keys.
		if !keysValid(ev) {
			st.Code = EKey
			return st
		}
		// K3. event_id, unique among the elements that reached K3.
		ev.id = EventID(ev.payload)
		if seen[ev.id] {
			st.Code = EDuplicateKeyEvent
			return st
		}
		seen[ev.id] = true
		// K4–K7.
		switch code := signaturesAndInception(ev); code {
		case "":
			usable = append(usable, ev)
		case EUnsupportedAlg:
			k4++
		default:
			st.Code = code
			return st
		}
	}
	for i := 0; i < k1; i++ {
		st.Notes = append(st.Notes, EUnsupportedKeyEvent)
	}
	for i := 0; i < k4; i++ {
		st.Notes = append(st.Notes, EUnsupportedAlg)
	}

	// K8. Resolution: every usable inception, then every usable rotation
	// whose prev is a resolved event_id. The set does not depend on the
	// order of the elements.
	children := map[string][]*event{}
	var queue []*event
	for _, ev := range usable {
		if ev.kind == KindInception {
			ev.identity = identityOfID(ev.id)
			ev.resolved = true
			queue = append(queue, ev)
		} else {
			children[ev.prev] = append(children[ev.prev], ev)
		}
	}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		for _, c := range children[p.id] {
			if !c.resolved {
				c.resolved = true
				c.parent = p
				queue = append(queue, c)
			}
		}
	}
	for _, ev := range usable {
		if ev.resolved {
			st.resolved = append(st.resolved, ev)
			st.byID[ev.id] = ev
		} else {
			st.gap[ev.identity] = true // a dangling rotation
		}
	}

	// K9. Chain checks, for each resolved rotation in array order, all
	// four clauses before the next rotation.
	for _, r := range st.resolved {
		if r.kind != KindRotation {
			continue
		}
		if code := chainCheck(r); code != "" {
			st.Code = code
			return st
		}
	}

	st.derive()
	return st
}

// isReserved is the second test of K1: e is an object whose member
// payload is an object whose member type is a string of the reserved
// family ^warded\.key-event\.[a-z0-9][a-z0-9-]{0,31}$ other than
// "warded.key-event.witnessed", which is decided (RFC-0002 §5.10) and
// checked by the schema like the plain type.
func isReserved(e canonical.Value) bool {
	if e.Kind != canonical.KindObject {
		return false
	}
	p, ok := e.Get("payload")
	if !ok || p.Kind != canonical.KindObject {
		return false
	}
	t, ok := getString(p, "type")
	return ok && t != TypeKeyEventWitnessed && isReservedType(t)
}

// isReservedType matches ^warded\.key-event\.[a-z0-9][a-z0-9-]{0,31}$.
func isReservedType(t string) bool {
	const prefix = TypeKeyEvent + "."
	if len(t) <= len(prefix) || t[:len(prefix)] != prefix {
		return false
	}
	suffix := t[len(prefix):]
	if len(suffix) > 32 || !isLowerAlnum(suffix[0]) {
		return false
	}
	for i := 1; i < len(suffix); i++ {
		if !isLowerAlnum(suffix[i]) && suffix[i] != '-' {
			return false
		}
	}
	return true
}

// keysValid is step K2: rules 5–6 for payload.key, then each compromised
// entry, then each witness key, then each signature key, in array order.
func keysValid(ev *event) bool {
	var keys []string
	if ev.key != "" {
		keys = append(keys, ev.key)
	}
	keys = append(keys, ev.compromised...)
	if ev.witnesses != nil {
		keys = append(keys, ev.witnesses.Keys...)
	}
	for _, s := range ev.sigs {
		keys = append(keys, s.Key)
	}
	for _, k := range keys {
		if _, err := identity.ValidateDIDKey(k); err != nil {
			return false
		}
	}
	return true
}

// signaturesAndInception runs K4–K7 on one element that passed K1–K3. It
// returns "" when the element is usable, EUnsupportedAlg when it is marked
// at K4, and otherwise the INVALID code.
func signaturesAndInception(ev *event) string {
	// K4. Only Ed25519.
	for _, s := range ev.sigs {
		if s.Alg != AlgEd25519 {
			return EUnsupportedAlg
		}
	}
	// K5. Every signature value passes RFC-0006 §6.4 steps 1–4 before K6
	// verifies any.
	for _, s := range ev.sigs {
		if _, err := identity.CheckSignatureEncoding(s.Value); err != nil {
			return ESignatureEncoding
		}
	}
	// K6. Each signature verifies over M("warded/v1/key-event", payload).
	msg := SigningInput(ev.payload)
	for _, s := range ev.sigs {
		pub, err := identity.ParseDIDKey(s.Key)
		if err != nil {
			return ESignature // unreachable: K1 checked rules 1–4
		}
		if identity.VerifySignature(pub, msg, s.Value) != nil {
			return ESignature
		}
	}
	// K7. An inception is signed by its op key only, and does not commit
	// to it. A witnessed inception designates neither its op key nor a
	// rotation key it commits to as a witness.
	if ev.kind == KindInception {
		if len(ev.sigs) != 1 || ev.sigs[0].Key != ev.key {
			return EKELAuthority
		}
		if contains(ev.digests, NextDigest(ev.key, ev.nonce)) {
			return EKEL
		}
		if ev.witnesses != nil {
			for _, w := range ev.witnesses.Keys {
				if w == ev.key || contains(ev.digests, NextDigest(w, ev.nonce)) {
					return EKEL
				}
			}
		}
	}
	return ""
}

// ancestors returns Anc(R) for a resolved rotation: its parent and every
// event reachable from it through prev.
func ancestors(r *event) []*event {
	var out []*event
	for p := r.parent; p != nil; p = p.parent {
		out = append(out, p)
	}
	return out
}

// chainCheck is K9 for one resolved rotation r (RFC-0002 §6.3).
func chainCheck(r *event) string {
	p := r.parent
	anc := ancestors(r)
	// Clause 1. Same identity, next sequence, parent not terminal.
	if r.identity != p.identity || r.sequence != p.sequence+1 || p.terminal() {
		return EKEL
	}
	// Clause 2. Signer rules 1–4 of RFC-0002 §5.7 with respect to p.
	if !signerRules(r, p, anc) {
		return EKELAuthority
	}
	// Clause 3. Declarations name ancestors' op keys; the new op key is
	// not declared, is not committed by the rotation itself (no
	// self-commitment) and was not committed as a rotation key by any
	// ancestor, revealed or not (no promotion).
	ancKeys := map[string]bool{}
	declared := map[string]bool{}
	for _, c := range r.compromised {
		declared[c] = true
	}
	for _, a := range anc {
		if a.key != "" {
			ancKeys[a.key] = true
		}
		for _, c := range a.compromised {
			declared[c] = true
		}
	}
	for _, c := range r.compromised {
		if !ancKeys[c] {
			return EKEL
		}
	}
	if r.key != "" {
		if declared[r.key] || contains(r.digests, NextDigest(r.key, r.nonce)) {
			return EKEL
		}
		if promoted(r.key, anc) {
			return EKEL
		}
	}
	// Clause 4. A witnessed rotation designates as a witness neither its
	// own op key, nor an op key of Anc(R) (compared as a set of op keys),
	// nor a rotation key it commits to.
	if r.witnesses != nil {
		for _, w := range r.witnesses.Keys {
			if (r.key != "" && w == r.key) || ancKeys[w] ||
				(len(r.digests) > 0 && contains(r.digests, NextDigest(w, r.nonce))) {
				return EKEL
			}
		}
	}
	return ""
}

// promoted reports whether an event of anc committed to k as a rotation
// key: nextdigest(k, A) ∈ A.next.digests for some A in anc (RFC-0002 §5.7,
// no promotion). An ancestor without next (a terminal rotation, whose
// child fails K9 clause 1) commits to nothing. For the parent, rule 2 of
// K9 clause 2 has already rejected a new op key it committed, since that
// key signs the rotation; the check covers it anyway.
func promoted(k string, anc []*event) bool {
	for _, a := range anc {
		if len(a.digests) > 0 && contains(a.digests, NextDigest(k, a.nonce)) {
			return true
		}
	}
	return false
}

// signerRules reports whether the rotation r satisfies the signer rules
// 1–4 of RFC-0002 §5.7 with respect to its parent p, whose ancestors
// (p included) are anc.
func signerRules(r, p *event, anc []*event) bool {
	var revealed []string // C: the rotation keys of p that r reveals
	for _, s := range r.sigs {
		if contains(p.digests, NextDigest(s.Key, p.nonce)) {
			revealed = append(revealed, s.Key)
		}
	}
	if int64(len(revealed)) < p.threshold { // rule 1
		return false
	}
	if r.key != "" && (!r.signedBy(r.key) || contains(revealed, r.key)) { // rule 2
		return false
	}
	for _, s := range r.sigs { // rule 3
		if !contains(revealed, s.Key) && (r.key == "" || s.Key != r.key) {
			return false
		}
	}
	for _, a := range anc { // rule 4
		if a.key != "" && contains(revealed, a.key) {
			return false
		}
	}
	return true
}

// derive computes the terms of RFC-0002 §6.4 for every identity with a
// resolved inception. It runs after K9, so the resolved events of each
// identity form a tree rooted at its inception.
func (st *State) derive() {
	for _, ev := range st.resolved {
		x := st.ids[ev.identity]
		if x == nil {
			x = &idState{fork: -1, opKeys: map[string]bool{}, compromised: map[string]bool{}, seals: map[string]bool{}}
			st.ids[ev.identity] = x
		}
		x.events = append(x.events, ev)
	}
	for _, x := range st.ids {
		// Fork: the smallest sequence at which two distinct events share
		// a prev (both then have the parent's sequence plus 1, by K9).
		byPrev := map[string]int{}
		for _, ev := range x.events {
			if ev.kind != KindRotation {
				continue
			}
			byPrev[ev.prev]++
			if byPrev[ev.prev] == 2 && (x.fork < 0 || ev.sequence < x.fork) {
				x.fork = ev.sequence
			}
		}
		for _, ev := range x.events {
			if ev.key != "" {
				x.opKeys[ev.key] = true
			}
			for _, c := range ev.compromised {
				x.compromised[c] = true
			}
			if x.fork >= 0 && ev.sequence >= x.fork {
				continue // not in Prefix
			}
			for _, s := range ev.seals {
				x.seals[s] = true
			}
			if x.tip == nil || ev.sequence > x.tip.sequence {
				x.tip = ev
			}
		}
	}
}

// Judgement is the outcome of KeyState: ok with a basis (Code ""), or a
// note with an INDETERMINATE code (Basis "").
type Judgement struct {
	Basis string
	Code  string
}

// KeyState judges a signature made for the did:warded actor x by the key k
// on a statement whose seal is given by seal (RFC-0002 §7.1, rules KS1 to
// KS6, the first matching rule wins). seal is called only at KS5. It must
// be called only on a State whose Code is "".
func (st *State) KeyState(x, k string, seal func() string) Judgement {
	ids := st.ids[x]
	switch {
	case ids == nil: // KS1
		return Judgement{Code: EKELMissing}
	case st.gap[x]: // KS2
		return Judgement{Code: EKELMissing}
	case !ids.opKeys[k]: // KS3
		return Judgement{Code: EKeyUnknown}
	}
	if ids.fork >= 0 { // KS4
		before := false
		for _, ev := range ids.events {
			if ev.key == k && ev.sequence < ids.fork {
				before = true
				break
			}
		}
		if !before {
			return Judgement{Code: EKELDuplicity}
		}
	}
	if ids.compromised[k] { // KS5
		if ids.seals[seal()] {
			return Judgement{Basis: BasisSealed}
		}
		return Judgement{Code: EKeyCompromised}
	}
	if ids.fork < 0 && !ids.tip.terminal() && ids.tip.key == k { // KS6
		return Judgement{Basis: BasisCurrent}
	}
	return Judgement{Basis: BasisSuperseded}
}

// InChain reports InChain(x, k) (RFC-0002 §7.3): x has a resolved
// inception and k is an op key of one of its resolved events.
func (st *State) InChain(x, k string) bool {
	ids := st.ids[x]
	return ids != nil && ids.opKeys[k]
}

// OpKeys returns OpKeys(x) (RFC-0002 §6.4), sorted; nil when x has no
// resolved inception.
func (st *State) OpKeys(x string) []string {
	ids := st.ids[x]
	if ids == nil {
		return nil
	}
	return sortedKeys(ids.opKeys)
}

// Witnesses returns Witnesses(x) (RFC-0002 §6.4): the witnesses member of
// Tip(x) when x has a resolved inception and Tip(x) is of the witnessed
// type, nil (none) otherwise. Under a fork, Tip(x) is the last event of
// Prefix(x). x is witnessed if and only if the result is not nil.
func (st *State) Witnesses(x string) *Witnesses {
	ids := st.ids[x]
	if ids == nil || ids.tip == nil {
		return nil
	}
	return ids.tip.witnesses
}

// holds reports whether E(x) holds an event whose event_id is id and
// whose sequence is seq (RFC-0002 §7.6, KF2).
func (st *State) holds(x, id string, seq int64) bool {
	ev := st.byID[id]
	return ev != nil && ev.identity == x && ev.sequence == seq
}

// HasGap reports whether some usable rotation is dangling.
func (st *State) HasGap() bool { return len(st.gap) > 0 }

// HasFork reports whether some identity has a fork.
func (st *State) HasFork() bool {
	for _, x := range st.ids {
		if x.fork >= 0 {
			return true
		}
	}
	return false
}

// IdentityReport is the identity report of RFC-0002 §7.5. Tip, Sequence,
// Terminal and Fork are nil (null) when the identity has no resolved
// inception; Fork also when it has no fork. Compromised is never nil.
type IdentityReport struct {
	Identity    string   `json:"identity"`
	Tip         *string  `json:"tip"`
	Sequence    *int64   `json:"sequence"`
	Terminal    *bool    `json:"terminal"`
	Fork        *int64   `json:"fork"`
	Compromised []string `json:"compromised"`
}

// KeyBasis is one key_basis entry of RFC-0002 §7.5.
type KeyBasis struct {
	Actor string `json:"actor"`
	Key   string `json:"key"`
	Basis string `json:"basis"`
}

// Report returns the identity report of x (RFC-0002 §7.5).
func (st *State) Report(x string) IdentityReport {
	r := IdentityReport{Identity: x, Compromised: []string{}}
	ids := st.ids[x]
	if ids == nil {
		return r
	}
	tip, seq, term := ids.tip.id, ids.tip.sequence, ids.tip.terminal()
	r.Tip, r.Sequence, r.Terminal = &tip, &seq, &term
	if ids.fork >= 0 {
		f := ids.fork
		r.Fork = &f
	}
	r.Compromised = sortedKeys(ids.compromised)
	return r
}

// Reports returns the identity reports of the given identities, sorted by
// identifier, without duplicates; never nil.
func (st *State) Reports(xs []string) []IdentityReport {
	set := map[string]bool{}
	for _, x := range xs {
		set[x] = true
	}
	out := []IdentityReport{}
	for _, x := range sortedKeys(set) {
		out = append(out, st.Report(x))
	}
	return out
}

// Identities returns the identities with a resolved inception, sorted.
func (st *State) Identities() []string {
	out := make([]string, 0, len(st.ids))
	for x := range st.ids {
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

// SortBasis sorts key_basis entries by actor, then key, then basis (byte
// order) and removes duplicates; it never returns nil.
func SortBasis(entries []KeyBasis) []KeyBasis {
	out := append([]KeyBasis{}, entries...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Actor != b.Actor {
			return a.Actor < b.Actor
		}
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		return a.Basis < b.Basis
	})
	n := 0
	for i, e := range out {
		if i == 0 || e != out[n-1] {
			out[n] = e
			n++
		}
	}
	return out[:n]
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
