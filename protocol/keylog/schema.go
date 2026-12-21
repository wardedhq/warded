// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Schema checks of RFC-0002 §5.4 and §5.6 (step K1) and of the key event
// log of §8 (step L1). Every function reports only "fits the schema" or
// not; the caller maps "not" to E_SCHEMA.

// hasExactly reports whether v is an object whose member names are all in
// required or optional, with every required name present.
func hasExactly(v canonical.Value, required, optional []string) bool {
	if v.Kind != canonical.KindObject {
		return false
	}
	for _, m := range v.Members {
		if !contains(required, m.Name) && !contains(optional, m.Name) {
			return false
		}
	}
	for _, r := range required {
		if _, ok := v.Get(r); !ok {
			return false
		}
	}
	return true
}

// getString returns member name of object v if it is a string.
func getString(v canonical.Value, name string) (string, bool) {
	m, ok := v.Get(name)
	if !ok || m.Kind != canonical.KindString {
		return "", false
	}
	return m.Str, true
}

// getInt returns member name of object v if it is a number (always an
// integer after warded-json-v1 parsing).
func getInt(v canonical.Value, name string) (int64, bool) {
	m, ok := v.Get(name)
	if !ok || m.Kind != canonical.KindNumber {
		return 0, false
	}
	return m.Int, true
}

func isLowerAlnum(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }

// isAlg matches ^[A-Za-z0-9-]{1,32}$.
func isAlg(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// isSigValue matches ^[A-Za-z0-9_-]{1,128}$.
func isSigValue(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// isDIDKey applies the syntax rules 1–4 of RFC-0002 §3.1.
func isDIDKey(s string) bool {
	_, err := identity.ParseDIDKey(s)
	return err == nil
}

// ascending checks that v is an array of min..max strings, each accepted
// by ok, in strictly ascending byte order (hence unique), and returns
// them.
func ascending(v canonical.Value, min, max int, ok func(string) bool) ([]string, bool) {
	if v.Kind != canonical.KindArray || len(v.Elems) < min || len(v.Elems) > max {
		return nil, false
	}
	out := make([]string, 0, len(v.Elems))
	for i, e := range v.Elems {
		if e.Kind != canonical.KindString || !ok(e.Str) {
			return nil, false
		}
		if i > 0 && out[i-1] >= e.Str {
			return nil, false
		}
		out = append(out, e.Str)
	}
	return out, true
}

// parseEvent is the schema part of K1: the envelope of RFC-0002 §5.6 and
// the payload of §5.4 for its kind, of type "warded.key-event" or, with
// the witnesses member of §5.10, "warded.key-event.witnessed". It is
// called only on an element that is not of another reserved key event
// type.
func parseEvent(e canonical.Value) (*event, bool) {
	if !hasExactly(e, []string{"payload", "signatures"}, nil) {
		return nil, false
	}
	ev := &event{}
	// signatures: 1–9 objects {alg, key, value}, strictly ascending by key.
	sv, _ := e.Get("signatures")
	if sv.Kind != canonical.KindArray || len(sv.Elems) < 1 || len(sv.Elems) > MaxSignatures {
		return nil, false
	}
	for i, s := range sv.Elems {
		if !hasExactly(s, []string{"alg", "key", "value"}, nil) {
			return nil, false
		}
		alg, ok1 := getString(s, "alg")
		key, ok2 := getString(s, "key")
		value, ok3 := getString(s, "value")
		if !ok1 || !ok2 || !ok3 || !isAlg(alg) || !isDIDKey(key) || !isSigValue(value) {
			return nil, false
		}
		if i > 0 && ev.sigs[i-1].Key >= key {
			return nil, false
		}
		ev.sigs = append(ev.sigs, Signature{Alg: alg, Key: key, Value: value})
	}
	// payload: exactly the members of its kind.
	p, _ := e.Get("payload")
	if p.Kind != canonical.KindObject {
		return nil, false
	}
	var ok bool
	t, ok := getString(p, "type")
	if !ok || (t != TypeKeyEvent && t != TypeKeyEventWitnessed) {
		return nil, false
	}
	witnessed := t == TypeKeyEventWitnessed
	// with adds the witnesses member, required in a witnessed event and
	// absent from the closed schema of the plain type.
	with := func(required ...string) []string {
		if witnessed {
			return append(required, "witnesses")
		}
		return required
	}
	if ev.kind, ok = getString(p, "kind"); !ok {
		return nil, false
	}
	switch ev.kind {
	case KindInception:
		if !hasExactly(p, with("type", "kind", "sequence", "nonce", "key", "next"), nil) {
			return nil, false
		}
	case KindRotation:
		if !hasExactly(p, with("type", "kind", "identity", "sequence", "prev", "nonce"),
			[]string{"key", "next", "compromised", "seals"}) {
			return nil, false
		}
		_, hasKey := p.Get("key")
		_, hasNext := p.Get("next")
		if hasKey != hasNext {
			return nil, false
		}
	default:
		return nil, false
	}
	if ev.sequence, ok = getInt(p, "sequence"); !ok {
		return nil, false
	}
	if ev.kind == KindInception && ev.sequence != 0 {
		return nil, false
	}
	if ev.kind == KindRotation {
		if ev.sequence < 1 || ev.sequence > MaxSequence {
			return nil, false
		}
		if ev.identity, ok = getString(p, "identity"); !ok || !identity.IsDIDWarded(ev.identity) {
			return nil, false
		}
		if ev.prev, ok = getString(p, "prev"); !ok || !canonical.IsHashRef(ev.prev) {
			return nil, false
		}
	}
	if ev.nonce, ok = getString(p, "nonce"); !ok {
		return nil, false
	}
	if nb, ok := identity.DecodeB64URL(ev.nonce); !ok || len(nb) < MinNonce || len(nb) > MaxNonce {
		return nil, false
	}
	if _, present := p.Get("key"); present {
		if ev.key, ok = getString(p, "key"); !ok || !isDIDKey(ev.key) {
			return nil, false
		}
	}
	if n, present := p.Get("next"); present {
		if !hasExactly(n, []string{"threshold", "digests"}, nil) {
			return nil, false
		}
		dv, _ := n.Get("digests")
		if ev.digests, ok = ascending(dv, 1, MaxDigests, canonical.IsHashRef); !ok {
			return nil, false
		}
		if ev.threshold, ok = getInt(n, "threshold"); !ok || ev.threshold < 1 || ev.threshold > int64(len(ev.digests)) {
			return nil, false
		}
	}
	if c, present := p.Get("compromised"); present {
		if ev.compromised, ok = ascending(c, 1, MaxCompromised, isDIDKey); !ok {
			return nil, false
		}
	}
	if s, present := p.Get("seals"); present {
		if ev.seals, ok = ascending(s, 1, MaxSeals, canonical.IsHashRef); !ok {
			return nil, false
		}
	}
	if witnessed {
		w, _ := p.Get("witnesses")
		if ev.witnesses, ok = parseWitnesses(w); !ok {
			return nil, false
		}
	}
	ev.payload = p
	return ev, true
}

// parseWitnesses checks the witnesses member of RFC-0002 §5.10: exactly
// threshold, keys and max_age; keys 1–8 did:key identifiers (rules 1–4),
// strictly ascending; threshold from 1 to the number of keys; max_age
// from 60 to 31536000.
func parseWitnesses(w canonical.Value) (*Witnesses, bool) {
	if !hasExactly(w, []string{"threshold", "keys", "max_age"}, nil) {
		return nil, false
	}
	kv, _ := w.Get("keys")
	keys, ok := ascending(kv, 1, MaxWitnesses, isDIDKey)
	if !ok {
		return nil, false
	}
	threshold, ok := getInt(w, "threshold")
	if !ok || threshold < 1 || threshold > int64(len(keys)) {
		return nil, false
	}
	maxAge, ok := getInt(w, "max_age")
	if !ok || maxAge < MinMaxAge || maxAge > MaxMaxAge {
		return nil, false
	}
	return &Witnesses{Threshold: threshold, Keys: keys, MaxAge: maxAge}, true
}

// checkLog is step L1 (RFC-0002 §8): the value is a key event log, and
// its key events are returned.
func checkLog(v canonical.Value) ([]canonical.Value, bool) {
	if !hasExactly(v, []string{"type", "key_events"}, nil) {
		return nil, false
	}
	if t, ok := getString(v, "type"); !ok || t != TypeLog {
		return nil, false
	}
	ke, _ := v.Get("key_events")
	if ke.Kind != canonical.KindArray || len(ke.Elems) > MaxEvents {
		return nil, false
	}
	return ke.Elems, true
}
