// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/negotiation"
)

// Schema checks of RFC-0005 §5.1, §6.1–§6.3 (steps N1 and V1). As in
// schema.go, every function reports only "fits the schema" or not; the
// caller maps "not" to E_SCHEMA.

// parsedGenesis holds what later steps need from a genesis that passed N1.
type parsedGenesis struct {
	founders []string
	policy   string
	origin   map[string]bool
}

// checkGenesis is step N1: every rule of RFC-0005 §5.1 except founder
// uniqueness (N2), founder key validity (N3) and the supported policy value
// (N5).
func checkGenesis(g canonical.Value) (parsedGenesis, bool) {
	var pg parsedGenesis
	if !hasExactly(g,
		[]string{"type", "spec", "nonce", "created_at", "title", "founders", "admission"},
		[]string{"intent", "origin"}) {
		return pg, false
	}
	if !isExactly(g, "type", negotiation.TypeNegotiation) || !isExactly(g, "spec", agreement.Spec) {
		return pg, false
	}
	nonce, ok := getString(g, "nonce")
	if !ok {
		return pg, false
	}
	if nb, ok := identity.DecodeB64URL(nonce); !ok || len(nb) < 16 || len(nb) > 64 {
		return pg, false
	}
	if ts, ok := getString(g, "created_at"); !ok || !canonical.IsTimestamp(ts) {
		return pg, false
	}
	if t, ok := getString(g, "title"); !ok || !byteLen(t, 256) {
		return pg, false
	}
	if _, present := g.Get("intent"); present {
		if t, ok := getString(g, "intent"); !ok || !byteLen(t, 4096) {
			return pg, false
		}
	}
	// founders: 1–32 actor identifiers (syntax rules of RFC-0002 §3.3,
	// either form); uniqueness is N2.
	fs, _ := g.Get("founders")
	if fs.Kind != canonical.KindArray || len(fs.Elems) < 1 || len(fs.Elems) > negotiation.MaxFounders {
		return pg, false
	}
	for _, f := range fs.Elems {
		if f.Kind != canonical.KindString || !isActorSyntax(f.Str) {
			return pg, false
		}
		pg.founders = append(pg.founders, f.Str)
	}
	// admission: exactly {policy}, policy matching the role pattern; the
	// supported value is N5.
	adm, _ := g.Get("admission")
	if !hasExactly(adm, []string{"policy"}, nil) {
		return pg, false
	}
	if pg.policy, ok = getString(adm, "policy"); !ok || !isRole(pg.policy) {
		return pg, false
	}
	// origin: 1–16 unique hashrefs.
	pg.origin = map[string]bool{}
	if o, present := g.Get("origin"); present {
		list, ok := stringSet(o, 1, negotiation.MaxOrigin, canonical.IsHashRef)
		if !ok {
			return pg, false
		}
		for _, h := range list {
			pg.origin[h] = true
		}
	}
	return pg, true
}

// parsedEvent holds an element of events that passed V1, and what later
// steps compute for it.
type parsedEvent struct {
	payload       canonical.Value
	negotiationID string
	actor         string
	kind          string
	prev          []string
	sig           parsedSignature

	invite    string   // join; "" when absent
	agreement string   // propose
	counters  string   // propose; "" when absent
	invitee   string   // invite
	proposal  string   // invite, reject, withdraw
	versions  []string // declare-conflict: the conflict key, sorted

	id            string // event_id (V4)
	usable        bool   // passed V8
	unestablished bool   // noted at V9 (RFC-0005 §8)
	resolved      bool   // G1
	admitted      bool   // G2
	inert         string // G2 code when resolved, established and not admitted
}

// kindMembers lists, per kind, the members it adds to the common payload
// (RFC-0005 §6.2): required, then optional.
var kindMembers = map[string][2][]string{
	negotiation.KindJoin:            {nil, {"invite"}},
	negotiation.KindPropose:         {{"agreement"}, {"counters"}},
	negotiation.KindInvite:          {{"invitee", "proposal"}, nil},
	negotiation.KindReject:          {{"proposal"}, {"reason"}},
	negotiation.KindWithdraw:        {{"proposal"}, nil},
	negotiation.KindDeclareConflict: {{"versions"}, {"reason"}},
}

var commonEventMembers = []string{"type", "spec", "negotiation_id", "actor", "kind", "prev", "signed_at"}

// checkEvent is step V1: the envelope of RFC-0005 §6.3 (with the signature
// syntax of RFC-0004 §6.2) and the payload of §6.1 and §6.2 for its kind.
// An unknown or reserved kind (resolve, §6.5) does not fit.
func checkEvent(e canonical.Value) (*parsedEvent, bool) {
	ev := &parsedEvent{}
	if !hasExactly(e, []string{"payload", "signature"}, nil) {
		return nil, false
	}
	p, _ := e.Get("payload")
	if p.Kind != canonical.KindObject {
		return nil, false
	}
	var ok bool
	if ev.kind, ok = getString(p, "kind"); !ok {
		return nil, false
	}
	members, known := kindMembers[ev.kind]
	if !known {
		return nil, false
	}
	required := append(append([]string{}, commonEventMembers...), members[0]...)
	if !hasExactly(p, required, members[1]) {
		return nil, false
	}
	if !isExactly(p, "type", negotiation.TypeEvent) || !isExactly(p, "spec", agreement.Spec) {
		return nil, false
	}
	if ev.negotiationID, ok = getString(p, "negotiation_id"); !ok || !canonical.IsHashRef(ev.negotiationID) {
		return nil, false
	}
	if ev.actor, ok = getString(p, "actor"); !ok || !isActorSyntax(ev.actor) {
		return nil, false
	}
	// prev: 0–16 hashrefs in strictly ascending byte order.
	pv, _ := p.Get("prev")
	if pv.Kind != canonical.KindArray || len(pv.Elems) > negotiation.MaxPrev {
		return nil, false
	}
	for i, x := range pv.Elems {
		if x.Kind != canonical.KindString || !canonical.IsHashRef(x.Str) {
			return nil, false
		}
		if i > 0 && pv.Elems[i-1].Str >= x.Str {
			return nil, false
		}
		ev.prev = append(ev.prev, x.Str)
	}
	if ts, ok := getString(p, "signed_at"); !ok || !canonical.IsTimestamp(ts) {
		return nil, false
	}
	// Event references are hashrefs; the invitee is an actor identifier;
	// versions is an array of 2–16 hashrefs in strictly ascending byte
	// order; reason is a string of 1–1024 bytes.
	ref := func(name string, dst *string) bool {
		if _, present := p.Get(name); !present {
			return true
		}
		s, ok := getString(p, name)
		if !ok || !canonical.IsHashRef(s) {
			return false
		}
		*dst = s
		return true
	}
	if !ref("invite", &ev.invite) || !ref("agreement", &ev.agreement) || !ref("counters", &ev.counters) ||
		!ref("proposal", &ev.proposal) {
		return nil, false
	}
	if _, present := p.Get("invitee"); present {
		if ev.invitee, ok = getString(p, "invitee"); !ok || !isActorSyntax(ev.invitee) {
			return nil, false
		}
	}
	if v, present := p.Get("versions"); present {
		if ev.versions, ok = ascendingHashRefs(v, negotiation.MinVersions, negotiation.MaxVersions); !ok {
			return nil, false
		}
	}
	if _, present := p.Get("reason"); present {
		if r, ok := getString(p, "reason"); !ok || !byteLen(r, negotiation.MaxReason) {
			return nil, false
		}
	}
	if ev.sig, ok = checkSignature(e); !ok {
		return nil, false
	}
	ev.payload = p
	return ev, true
}
