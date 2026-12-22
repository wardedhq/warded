// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"sort"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// event is a key event: an element of the presented key events that passed
// K1 and K2, or the event that a record of a key snapshot describes. It is
// not modified after K7, so that every run of a call shares the events of
// the supplied key history.
type event struct {
	payload     canonical.Value // unset for the event of a record
	kind        string
	identity    string // Id(E): payload.identity, or identity(E) for an inception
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

	id string // event_id (K3)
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

// node is a node of the key event tree of one run (RFC-0002 §6.2): a
// usable element of the presented key events, or the event of a snapshot
// record that no usable element is (a pure record node).
type node struct {
	*event
	record bool  // a pure record node (K8a)
	proven bool  // a supplied rotation that passed K9 in the history run (H6)
	real   bool  // in R0: reaches its inception through elements only (K8)
	in     bool  // in R1 (K8a)
	parent *node // the node of R1 whose event_id is prev
}

// supplied is an element of the supplied key event logs that survived the
// merge of H4, with the outcome of K1–K7 for it.
type supplied struct {
	ev     *event // nil for an element marked at K1
	marked bool   // marked at K4
	proven bool   // a rotation that was resolved, and passed K9, at H6
}

// State is the outcome of steps K1–K9 (RFC-0002 §6) on a list of key
// events and a supplied key history, and the derived state of §6.4 when no
// step failed.
type State struct {
	// Code is the INVALID code of the first failing step, "" when no step
	// failed. The other fields are meaningful only when Code is "".
	Code string
	// Notes are the pending notes of K1 (E_UNSUPPORTED_KEY_EVENT) then K4
	// (E_UNSUPPORTED_ALG), one per marked element, each in the order of the
	// presented key events (RFC-0002 §6.1). The caller appends them to its
	// own notes.
	Notes []string

	nodes    []*node             // R1: the elements in order, then the pure record nodes
	byID     map[string]*node    // R1 by event_id
	ids      map[string]*idState // E(X) and its terms, per identity X
	gap      map[string]bool     // Gap(X): identities of dangling rotations
	conflict map[string]bool     // Conflict(X)
	snaps    []*snapshot         // the supplied key snapshots
	walked   int                 // the ancestors that K9 read, which RFC-0002 §6.4 bounds
}

// idState holds the terms of RFC-0002 §6.4 for one identity X whose E(X)
// is not empty. Under Conflict(X) only opKeys is set.
type idState struct {
	nodes       []*node
	fork        int64 // -1 when there is no fork
	tip         *node
	opKeys      map[string]bool
	compromised map[string]bool
	seals       map[string]bool
}

// Check runs K1–K9 on the presented key events elems (RFC-0002 §6), in
// array order, and derives the key state, with no supplied key history.
func Check(elems []canonical.Value) *State { return check(elems, nil, nil) }

// CheckWithHistory is Check with the supplied key history h (nil holds
// none): the presented key events are elems, then the elements of h
// (RFC-0002 §6), and the records of h's key snapshots are nodes of the key
// event tree (§6.2).
func CheckWithHistory(elems []canonical.Value, h *CheckedHistory) *State {
	if h == nil {
		return check(elems, nil, nil)
	}
	return check(elems, h.elems, h.snaps)
}

// check runs K1–K9 on the presented key events U, the elements own then
// the supplied elements, with the key snapshots snaps, and derives the key
// state.
func check(own []canonical.Value, more []supplied, snaps []*snapshot) *State {
	st := &State{byID: map[string]*node{}, ids: map[string]*idState{}, gap: map[string]bool{},
		conflict: map[string]bool{}, snaps: snaps}
	var usable []*node
	k1, k4 := 0, 0
	seen := map[string]bool{}
	for _, e := range own {
		// K1, K2.
		ev, code := readElement(e)
		switch code {
		case "":
		case EUnsupportedKeyEvent:
			k1++
			continue
		default:
			st.Code = code
			return st
		}
		// K3. event_id, unique among the own elements that reached K3.
		if seen[ev.id] {
			st.Code = EDuplicateKeyEvent
			return st
		}
		seen[ev.id] = true
		// K4–K7.
		switch code := signaturesAndInception(ev); code {
		case "":
			usable = append(usable, &node{event: ev})
		case EUnsupportedAlg:
			k4++
		default:
			st.Code = code
			return st
		}
	}
	// The supplied elements: H4 ran K1, K2 and K4–K7, which read nothing but
	// the element, and none failed. K3 merges a copy of an own element,
	// usable or not: the copy of the bundle wins.
	for _, s := range more {
		switch {
		case s.ev == nil:
			k1++
		case seen[s.ev.id]:
		case s.marked:
			k4++
		default:
			usable = append(usable, &node{event: s.ev, proven: s.proven})
		}
	}
	for i := 0; i < k1; i++ {
		st.Notes = append(st.Notes, EUnsupportedKeyEvent)
	}
	for i := 0; i < k4; i++ {
		st.Notes = append(st.Notes, EUnsupportedAlg)
	}

	differs := st.resolve(usable)
	if code := st.chainChecks(differs); code != "" {
		st.Code = code
		return st
	}
	st.derive()
	return st
}

// readElement runs K1 and K2 on one element. The witnessed type is checked
// like the plain type; another reserved key event type gives
// E_UNSUPPORTED_KEY_EVENT (a mark, not a failure) and no event. The event
// carries its event_id (K3) and Id(E).
func readElement(e canonical.Value) (*event, string) {
	if isReserved(e) {
		return nil, EUnsupportedKeyEvent
	}
	ev, ok := parseEvent(e)
	if !ok {
		return nil, ESchema
	}
	if !keysValid(ev) {
		return nil, EKey
	}
	ev.id = EventID(ev.payload)
	if ev.kind == KindInception {
		ev.identity = identityOfID(ev.id)
	}
	return ev, ""
}

// resolve is K8, K8a and KC (RFC-0002 §6.2, §6.3): it builds the key event
// tree from the usable elements, in order, and the key snapshots, and
// marks the identities of the snapshots whose records disagree with an
// element that covers them. It reports whether some record did. The tree
// does not depend on the order of the elements.
func (st *State) resolve(usable []*node) (differs bool) {
	elements := map[string]*node{}
	children := map[string][]*node{}
	var queue []*node
	for _, n := range usable {
		elements[n.id] = n
		if n.kind == KindInception {
			n.real, n.in = true, true
			queue = append(queue, n)
		} else {
			children[n.prev] = append(children[n.prev], n)
		}
	}
	// spread adds to R1 every rotation reachable from the queued nodes.
	spread := func(real bool) {
		for len(queue) > 0 {
			p := queue[0]
			queue = queue[1:]
			for _, c := range children[p.id] {
				if !c.in {
					c.in, c.real, c.parent = true, real, p
					queue = append(queue, c)
				}
			}
		}
	}
	// K8. R0: every usable inception, then every usable rotation whose prev
	// is the event_id of an element of R0.
	spread(true)
	// K8a. R1: R0, every pure record node, and every usable rotation whose
	// prev is the event_id of a node of R1. A usable element whose event_id
	// is in a record covers that record.
	var records []*node
	for _, s := range st.snaps {
		for _, r := range s.records {
			if e := elements[r.id]; e != nil {
				// KC. The element that covers a record agrees with it.
				if !sameEvent(e.event, r) {
					differs = true
					st.conflict[s.identity] = true
				}
				continue
			}
			n := &node{event: r, record: true, in: true}
			records = append(records, n)
			queue = append(queue, n)
		}
	}
	spread(false)

	for _, n := range usable {
		if n.in {
			st.nodes = append(st.nodes, n)
		} else {
			st.gap[n.identity] = true // a dangling rotation
		}
	}
	st.nodes = append(st.nodes, records...)
	for _, n := range st.nodes {
		st.byID[n.id] = n
	}
	for _, n := range records {
		if n.kind == KindRotation {
			n.parent = st.byID[n.prev] // nil only under a conflict of its snapshot
		}
	}
	return differs
}

// sameEvent is KC (RFC-0002 §6.3): the element e has the fields of the
// event r that a record describes. Absent equals absent; seals are not
// compared, a record has none.
func sameEvent(e, r *event) bool {
	if e.kind != r.kind || e.identity != r.identity || e.sequence != r.sequence || e.prev != r.prev ||
		e.nonce != r.nonce || e.key != r.key || e.threshold != r.threshold ||
		!equalStrings(e.digests, r.digests) || !equalStrings(e.compromised, r.compromised) {
		return false
	}
	if e.witnesses == nil || r.witnesses == nil {
		return e.witnesses == r.witnesses
	}
	return e.witnesses.Threshold == r.witnesses.Threshold && e.witnesses.MaxAge == r.witnesses.MaxAge &&
		equalStrings(e.witnesses.Keys, r.witnesses.Keys)
}

// chainChecks is K9 for each rotation of R1 that is an element, in the
// order of the presented key events, all four clauses before the next
// rotation (RFC-0002 §6.3). It returns the code of the first failing
// rotation of R0. A failing anchored rotation (R1 without R0) fails
// nothing: it marks a conflict of its identity and of its parent's.
//
// Two cases are skipped, which changes no outcome. K9 reads the rotation,
// the signature keys of the rotation and the payload fields of its
// ancestors only: a supplied rotation that passed it in the history run
// passes it here unless an element disagrees with a record (differs). And
// an anchored rotation whose failure would mark nothing new needs no
// check.
//
// Where an element disagrees with a record, the marks of clause 1 come
// first, which keeps the run within the bounds of §6.4. Such elements can
// join the records of several key snapshots into one chain. But a rotation
// of R0 descends from elements only, and all the ancestors of an anchored
// rotation that is still examined are of its own identity, which has one
// key snapshot at most (H3).
func (st *State) chainChecks(differs bool) string {
	mark := func(r *node) {
		st.conflict[r.identity] = true
		st.conflict[r.parent.identity] = true
	}
	var rotations []*node
	for _, n := range st.nodes {
		if !n.record && n.kind == KindRotation {
			rotations = append(rotations, n)
		}
	}
	if differs {
		for _, r := range rotations {
			if !r.real && !follows(r.event, r.parent.event) {
				mark(r)
			}
		}
	}
	for _, r := range rotations {
		if r.proven && !differs {
			continue
		}
		if !r.real && st.conflict[r.identity] && st.conflict[r.parent.identity] {
			continue
		}
		anc := ancestors(r, len(st.nodes))
		st.walked += len(anc)
		code := chainCheck(r.event, anc)
		if code == "" {
			continue
		}
		if r.real {
			return code
		}
		mark(r)
	}
	return ""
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

// ancestors returns Anc(R) for a rotation r of R1: its parent and every
// node reached from it through prev, the parent first. A chain has at most
// max nodes: the walk stops there, because the records of a snapshot that
// an element contradicts (KC) can close a loop, whose nodes the walk then
// returns more than once. K9 reads the list as a set.
func ancestors(r *node, max int) []*event {
	var out []*event
	for p := r.parent; p != nil && len(out) < max; p = p.parent {
		out = append(out, p.event)
	}
	return out
}

// follows is clause 1 of K9 for the rotation r and its parent p: the same
// identity, the next sequence, and a parent that is not terminal.
func follows(r, p *event) bool {
	return r.identity == p.identity && r.sequence == p.sequence+1 && !p.terminal()
}

// chainCheck is K9 for one rotation r whose ancestors, its parent first,
// are anc (RFC-0002 §6.3).
func chainCheck(r *event, anc []*event) string {
	p := anc[0]
	if !follows(r, p) {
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
	for _, c := range r.compromised {
		if !opKeyOf(c, anc) {
			return EKEL
		}
	}
	if r.key != "" {
		if contains(r.compromised, r.key) || contains(r.digests, NextDigest(r.key, r.nonce)) {
			return EKEL
		}
		for _, a := range anc {
			if contains(a.compromised, r.key) {
				return EKEL
			}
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
			if w == r.key || opKeyOf(w, anc) ||
				(len(r.digests) > 0 && contains(r.digests, NextDigest(w, r.nonce))) {
				return EKEL
			}
		}
	}
	return ""
}

// opKeyOf reports whether k is the op key of an event of anc.
func opKeyOf(k string, anc []*event) bool {
	for _, a := range anc {
		if a.key == k {
			return true
		}
	}
	return false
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

// derive computes the terms of RFC-0002 §6.4 for every identity X whose
// E(X) is not empty. It runs after K9: unless X is in conflict, the nodes
// of X form a tree rooted at its inception. Under Conflict(X) nothing of
// X's state is established, and only E(X) and OpKeys(X) are kept.
func (st *State) derive() {
	for _, n := range st.nodes {
		x := st.ids[n.identity]
		if x == nil {
			x = &idState{fork: -1, opKeys: map[string]bool{}, compromised: map[string]bool{}, seals: map[string]bool{}}
			st.ids[n.identity] = x
		}
		x.nodes = append(x.nodes, n)
		if n.key != "" {
			x.opKeys[n.key] = true
		}
	}
	for id, x := range st.ids {
		if st.conflict[id] {
			continue
		}
		// Fork: the smallest sequence at which two distinct nodes share a
		// prev (both then have the parent's sequence plus 1, by K9).
		byPrev := map[string]int{}
		for _, n := range x.nodes {
			if n.kind != KindRotation {
				continue
			}
			byPrev[n.prev]++
			if byPrev[n.prev] == 2 && (x.fork < 0 || n.sequence < x.fork) {
				x.fork = n.sequence
			}
		}
		for _, n := range x.nodes {
			for _, c := range n.compromised {
				x.compromised[c] = true
			}
			if x.fork >= 0 && n.sequence >= x.fork {
				continue // not in Prefix
			}
			for _, s := range n.seals { // none on a pure record node
				x.seals[s] = true
			}
			if x.tip == nil || n.sequence > x.tip.sequence {
				x.tip = n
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
// on a statement whose seal is given by seal (RFC-0002 §7.1, rules KS0 to
// KS6, the first matching rule wins). seal is called only at KS5. It must
// be called only on a State whose Code is "".
func (st *State) KeyState(x, k string, seal func() string) Judgement {
	ids := st.ids[x]
	switch {
	case st.conflict[x]: // KS0
		return Judgement{Code: EKeySnapshotConflict}
	case ids == nil: // KS1
		return Judgement{Code: EKELMissing}
	case st.gap[x]: // KS2
		return Judgement{Code: EKELMissing}
	case !ids.opKeys[k]: // KS3
		return Judgement{Code: EKeyUnknown}
	}
	if ids.fork >= 0 { // KS4
		before := false
		for _, n := range ids.nodes {
			if n.key == k && n.sequence < ids.fork {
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

// InChain reports InChain(x, k) (RFC-0002 §7.3): k is an op key of a node
// of E(x), whether or not x is in conflict with a key snapshot.
func (st *State) InChain(x, k string) bool {
	ids := st.ids[x]
	return ids != nil && ids.opKeys[k]
}

// OpKeys returns OpKeys(x) (RFC-0002 §6.4), sorted; nil when E(x) is
// empty.
func (st *State) OpKeys(x string) []string {
	ids := st.ids[x]
	if ids == nil {
		return nil
	}
	return sortedKeys(ids.opKeys)
}

// Witnesses returns Witnesses(x) (RFC-0002 §6.4): the witness
// configuration of Tip(x), of an element or of a record, when Tip(x) is of
// the witnessed type, nil (none) otherwise. Under a fork, Tip(x) is the
// last node of Prefix(x); under Conflict(x), or when E(x) is empty, there
// is none. x is witnessed if and only if the result is not nil.
func (st *State) Witnesses(x string) *Witnesses {
	ids := st.ids[x]
	if ids == nil || ids.tip == nil {
		return nil
	}
	return ids.tip.witnesses
}

// holds reports whether E(x) holds a node whose event_id is id and whose
// sequence is seq (RFC-0002 §7.6, KF2): an event of the bundle, of the
// supplied logs or of a key snapshot.
func (st *State) holds(x, id string, seq int64) bool {
	n := st.byID[id]
	return n != nil && n.identity == x && n.sequence == seq
}

// KeySnapshots returns the key_snapshots member of a result (RFC-0002
// §7.5): the snapshot_id of each supplied key snapshot whose identity has
// a report in reports, in byte order; never nil.
func (st *State) KeySnapshots(reports []IdentityReport) []string {
	out := []string{}
	for _, s := range st.snaps {
		for _, r := range reports {
			if r.Identity == s.identity {
				out = append(out, s.id)
				break
			}
		}
	}
	sort.Strings(out)
	return out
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
// Terminal and Fork are nil (null) when no state of the identity is
// established (no node, or a conflict with a key snapshot); Fork also when
// it has no fork. Compromised is never nil.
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
	if ids == nil || st.conflict[x] {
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

// Identities returns the identities X whose E(X) is not empty, sorted.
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

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
