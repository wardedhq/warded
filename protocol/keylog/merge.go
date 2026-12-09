// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"github.com/wardedhq/warded/protocol/canonical"
)

// Merge merges lists of key events by event_id, as RFC-0002 §5.9 requires
// of assemblers and of whoever adds key events to a bundle. elems is the
// concatenation of the lists, in order. For each event_id, in order of
// first appearance, Merge keeps one copy: the first that passes K1–K7 on
// its own and, for a rotation whose parent is among the merged events, the
// signer rules of K9 clause 2; failing that, the first that passes K1–K7;
// failing that, the first copy, so that the defect stays visible. Elements
// that are not key events (of a reserved type, or failing the schema of
// K1) are kept once each, compared by their canonical form.
//
// Merge does not otherwise validate the result: verify it with
// VerifyKeyEvents, or with the bundle that carries it.
func Merge(elems []canonical.Value) []canonical.Value {
	type group struct {
		copies []canonical.Value
		parsed []*event // nil for an element that is not a key event
	}
	var order []string
	groups := map[string]*group{}
	rep := map[string]*event{} // one parsed copy per event_id
	for _, e := range elems {
		var key string
		var ev *event
		if !isReserved(e) {
			if p, ok := parseEvent(e); ok {
				ev = p
				ev.id = EventID(ev.payload)
				key = ev.id
				if _, seen := rep[key]; !seen {
					rep[key] = ev
				}
			}
		}
		if ev == nil {
			key = "raw " + string(canonical.Encode(e))
		}
		g := groups[key]
		if g == nil {
			g = &group{}
			groups[key] = g
			order = append(order, key)
		}
		g.copies = append(g.copies, e)
		g.parsed = append(g.parsed, ev)
	}
	// Identities of inceptions, for the parents of rotations.
	for _, ev := range rep {
		if ev.kind == KindInception {
			ev.identity = identityOfID(ev.id)
		}
	}
	// ancestorsOf returns the merged parent of a rotation and its own
	// ancestors through prev, or nil when the parent is absent.
	ancestorsOf := func(r *event) []*event {
		var out []*event
		seen := map[string]bool{}
		for p := rep[r.prev]; p != nil && !seen[p.id]; {
			seen[p.id] = true
			out = append(out, p)
			if p.kind != KindRotation {
				break
			}
			p = rep[p.prev]
		}
		return out
	}

	out := make([]canonical.Value, 0, len(order))
	for _, key := range order {
		g := groups[key]
		chosen, fallback := -1, -1
		for i, ev := range g.parsed {
			if ev == nil || !keysValid(ev) || signaturesAndInception(ev) != "" {
				continue
			}
			if fallback < 0 {
				fallback = i
			}
			if ev.kind == KindRotation {
				if anc := ancestorsOf(ev); len(anc) > 0 && !signerRules(ev, anc[0], anc) {
					continue
				}
			}
			chosen = i
			break
		}
		switch {
		case chosen >= 0:
			out = append(out, g.copies[chosen])
		case fallback >= 0:
			out = append(out, g.copies[fallback])
		default:
			out = append(out, g.copies[0])
		}
	}
	return out
}

// EventIdentity returns the did:warded identity a key event element
// belongs to: identity(I) for an inception (RFC-0002 §2.2), the identity
// member for a rotation (§5.3). It reports false for an element that is
// not a key event: of a reserved type, or failing the schema of K1.
func EventIdentity(e canonical.Value) (string, bool) {
	if isReserved(e) {
		return "", false
	}
	ev, ok := parseEvent(e)
	if !ok {
		return "", false
	}
	if ev.kind == KindInception {
		return identityOfID(EventID(ev.payload)), true
	}
	return ev.identity, true
}
