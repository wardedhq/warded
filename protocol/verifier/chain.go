// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
)

// chainContext holds the inputs of VerifyChain (RFC-0003 §10.1) that do
// not depend on the consent.
type chainContext struct {
	versionID      string            // matched by agreements caveats (RFC-0003 §7.3)
	needsRootScope bool              // the agreement has base or resolves
	participants   map[string]string // participant actor → role
	commitBy       []string          // commitments[].by, in order
	byID           map[string]*parsedDelegation
	statuses       []*parsedStatus // usable statuses only
	revoked        map[[2]string]bool
	partyKeys      map[string]bool // OpKeys(p) of every did:warded participant p
	at             string
}

type outcomeKind int

const (
	outcomeCounted outcomeKind = iota
	outcomeUncounted
	outcomeNote
	outcomeFail
)

// chainOutcome is the result of VerifyChain: counted(entry), uncounted,
// note code or fail code.
type chainOutcome struct {
	kind      outcomeKind
	code      string
	entry     AuthorityEntry
	unchecked bool // counted, and some link has check=none
}

func noteOutcome(code string) chainOutcome { return chainOutcome{kind: outcomeNote, code: code} }
func failOutcome(code string) chainOutcome { return chainOutcome{kind: outcomeFail, code: code} }

// verifyChain is VerifyChain(participant, signer, context, delegations,
// statuses, at) of RFC-0003 §10.2, steps C10 to C15 with C14a.
func (c *chainContext) verifyChain(participant, signer, leafID, role string) chainOutcome {
	// C10. Resolve from leaf to root, at most authority.MaxChain links.
	var collected []*parsedDelegation
	id := leafID
	for k := 1; k <= authority.MaxChain; k++ {
		d, ok := c.byID[id]
		if !ok {
			return noteOutcome(EAuthorityMissing)
		}
		if !d.usable {
			// Unusable at D9: the key-state code recorded there. Unusable
			// at D6: uncounted, its E_UNSUPPORTED_ALG already noted.
			if d.keyCode != "" {
				return noteOutcome(d.keyCode)
			}
			return chainOutcome{kind: outcomeUncounted}
		}
		collected = append(collected, d)
		if d.parent == "" {
			break
		}
		if k == authority.MaxChain {
			return failOutcome(EAuthorityChain)
		}
		id = d.parent
	}
	n := len(collected)
	chain := make([]*parsedDelegation, n)
	for i, d := range collected {
		chain[n-1-i] = d
	}
	leaf := chain[n-1]

	// C11. Shape.
	if chain[0].issuer != participant || leaf.audience != signer {
		return failOutcome(EAuthorityChain)
	}
	for i := 1; i < n; i++ {
		if chain[i].issuer != chain[i-1].audience {
			return failOutcome(EAuthorityChain)
		}
	}

	// C12. Attenuation between every parent P and child C.
	for i := 1; i < n; i++ {
		if !attenuates(chain[i-1], chain[i]) {
			return failOutcome(EAmplification)
		}
	}

	// C13. Leaf scope.
	if !c.inScope(chain, participant, role) {
		return failOutcome(EScope)
	}

	// C14. Revocation by the link's own issuer.
	for _, d := range chain {
		if c.revoked[[2]string{d.issuer, d.id}] {
			return failOutcome(ERevoked)
		}
	}

	// C14a. No link audience is an op key of a did:warded participant
	// (RFC-0003 §7.7).
	for _, d := range chain {
		if c.partyKeys[d.audience] {
			return noteOutcome(EPartyKey)
		}
	}

	// C15. Time-dependent checks: the only steps that read at.
	if c.at < leaf.notBefore {
		return noteOutcome(EAuthorityNotYetValid)
	}
	if c.at >= leaf.notAfter {
		return noteOutcome(EAuthorityExpired)
	}
	entry := AuthorityEntry{Participant: participant, Signer: signer,
		Chain: make([]string, n), StatusTimes: make([]*string, n)}
	unchecked := false
	for i, d := range chain {
		entry.Chain[i] = d.id
		if !d.checkStatus {
			unchecked = true
			continue
		}
		t, fresh := c.freshness(d)
		if !fresh {
			return noteOutcome(ERevocationStale)
		}
		entry.StatusTimes[i] = &t
	}
	return chainOutcome{kind: outcomeCounted, entry: entry, unchecked: unchecked}
}

// subset reports whether every element of child is in parent.
func subset(child, parent []string) bool {
	in := map[string]bool{}
	for _, p := range parent {
		in[p] = true
	}
	for _, c := range child {
		if !in[c] {
			return false
		}
	}
	return true
}

// attenuates is the C12 check for one parent/child pair (RFC-0003 §7).
func attenuates(p, c *parsedDelegation) bool {
	if !subset(c.actions, p.actions) || !subset(c.roles, p.roles) {
		return false
	}
	if p.agreements != nil && (c.agreements == nil || !subset(c.agreements, p.agreements)) {
		return false
	}
	if p.counterparties != nil && (c.counterparties == nil || !subset(c.counterparties, p.counterparties)) {
		return false
	}
	if p.commitNone && !c.commitNone {
		return false
	}
	if p.delegate < 1 || c.delegate > p.delegate-1 {
		return false
	}
	return c.notBefore >= p.notBefore && c.notAfter <= p.notAfter
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// inScope is the C13 check of the leaf against the consent and the
// agreement, the root rule of amendments and resolutions (RFC-0003 §7.3),
// and the rule that no link audience is a participant.
func (c *chainContext) inScope(chain []*parsedDelegation, participant, role string) bool {
	leaf := chain[len(chain)-1]
	if !has(leaf.actions, authority.ActionConsent) || !has(leaf.roles, role) {
		return false
	}
	// A leaf agreements caveat lists exact version_ids.
	if leaf.agreements != nil && !has(leaf.agreements, c.versionID) {
		return false
	}
	// An agreement with base or resolves needs an agreements caveat on the
	// root, which only the principal signs; after C12 every link then has
	// one, and the leaf's lists version_id.
	if c.needsRootScope && chain[0].agreements == nil {
		return false
	}
	if leaf.counterparties != nil {
		for actor := range c.participants {
			if actor != participant && !has(leaf.counterparties, actor) {
				return false
			}
		}
	}
	if leaf.commitNone && has(c.commitBy, participant) {
		return false
	}
	for _, d := range chain {
		if _, isParticipant := c.participants[d.audience]; isParticipant {
			return false
		}
	}
	return true
}

// freshness reports whether link d (check=status) is fresh at c.at
// (RFC-0003 §9) and, if so, the greatest issued_at among the usable
// statuses that make it fresh (RFC-0003 §10.3).
func (c *chainContext) freshness(d *parsedDelegation) (string, bool) {
	best, fresh := "", false
	lower := canonical.Secs(c.at) - d.maxAge // may be negative
	for _, st := range c.statuses {
		if st.issuer != d.issuer || !st.active[d.id] || st.issuedAt > c.at {
			continue
		}
		if lower > canonical.Secs(st.issuedAt) {
			continue
		}
		if !fresh || st.issuedAt > best {
			best, fresh = st.issuedAt, true
		}
	}
	return best, fresh
}
