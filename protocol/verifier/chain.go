// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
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
	judge          *keyJudge       // the key state and checkpoints, for C15.2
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
	// C10. Resolve from leaf to root.
	chain, out, ok := resolveChain(c.byID, leafID)
	if !ok {
		return out
	}

	// C11. Shape: the root issued by the participant, then the links
	// common to every chain.
	if chain[0].issuer != participant || !linked(chain, signer) {
		return failOutcome(EAuthorityChain)
	}

	// C12. Attenuation between every parent P and child C.
	if !attenuated(chain) {
		return failOutcome(EAmplification)
	}

	// C13. Leaf scope.
	if !c.inScope(chain, participant, role) {
		return failOutcome(EScope)
	}

	// C14. Revocation by the link's own issuer.
	if isRevoked(chain, c.revoked) {
		return failOutcome(ERevoked)
	}

	// C14a. No link audience is an op key of a did:warded participant
	// (RFC-0003 §7.7).
	for _, d := range chain {
		if c.partyKeys[d.audience] {
			return noteOutcome(EPartyKey)
		}
	}

	// C15. Time-dependent checks: the only steps that read at.
	ids, times, unchecked, code := timeChecks(chain, c.statuses, c.judge, c.at)
	if code != "" {
		return noteOutcome(code)
	}
	entry := AuthorityEntry{Participant: participant, Signer: signer, Chain: ids, StatusTimes: times}
	return chainOutcome{kind: outcomeCounted, entry: entry, unchecked: unchecked}
}

// resolveChain is step C10 of RFC-0003 §10.2, shared by VerifyChain and
// RFC-0007 VerifyRequest: it resolves the chain whose leaf has the
// delegation_id leafID, from leaf to root, over at most
// authority.MaxChain links, and returns it root first, with ok = true.
// Otherwise it returns the outcome: note E_AUTHORITY_MISSING for a
// missing link; note X for a link made unusable at D9 with the key-state
// code X; uncounted for a link made unusable at D6 (its
// E_UNSUPPORTED_ALG was noted there); fail E_AUTHORITY_CHAIN for an
// eighth link that still has a parent, which is not looked up.
func resolveChain(byID map[string]*parsedDelegation, leafID string) ([]*parsedDelegation, chainOutcome, bool) {
	var collected []*parsedDelegation
	id := leafID
	for k := 1; k <= authority.MaxChain; k++ {
		d, ok := byID[id]
		if !ok {
			return nil, noteOutcome(EAuthorityMissing), false
		}
		if out, ok := usableLink(d); !ok {
			return nil, out, false
		}
		collected = append(collected, d)
		if d.parent == "" {
			break
		}
		if k == authority.MaxChain {
			return nil, failOutcome(EAuthorityChain), false
		}
		id = d.parent
	}
	n := len(collected)
	chain := make([]*parsedDelegation, n)
	for i, d := range collected {
		chain[n-1-i] = d
	}
	return chain, chainOutcome{}, true
}

// usableLink is C10 step 3 for one link d: true if d is usable;
// otherwise the outcome note X if d was made unusable at D9 with the
// key-state code X, or uncounted if it was made unusable at D6 (its
// E_UNSUPPORTED_ALG was noted there).
func usableLink(d *parsedDelegation) (chainOutcome, bool) {
	switch {
	case d.usable:
		return chainOutcome{}, true
	case d.keyCode != "":
		return noteOutcome(d.keyCode), false
	default:
		return chainOutcome{kind: outcomeUncounted}, false
	}
}

// linked is the part of step C11 that consents and requests share
// (RFC-0003 C11, RFC-0007 C11): each link is issued by the audience of
// its parent, and the leaf's audience is signer, the key that signed the
// consent or the request. (C10 already guarantees the parent links.)
func linked(chain []*parsedDelegation, signer string) bool {
	for i := 1; i < len(chain); i++ {
		if chain[i].issuer != chain[i-1].audience {
			return false
		}
	}
	return chain[len(chain)-1].audience == signer
}

// attenuated is step C12: every link attenuates its parent. A one-link
// chain has no pair and always passes.
func attenuated(chain []*parsedDelegation) bool {
	for i := 1; i < len(chain); i++ {
		if !attenuates(chain[i-1], chain[i]) {
			return false
		}
	}
	return true
}

// isRevoked is step C14: some link is in RevokedSet, as the pair of its
// own issuer and its delegation_id (RFC-0003 §8).
func isRevoked(chain []*parsedDelegation, revoked map[[2]string]bool) bool {
	for _, d := range chain {
		if revoked[[2]string{d.issuer, d.id}] {
			return true
		}
	}
	return false
}

// timeChecks is step C15 of RFC-0003 §10.2, the only part of VerifyChain
// that reads at: the leaf window (C15.1), then the key-state freshness of
// a did:warded root issuer (C15.2, RFC-0002 §7.6), then the freshness of
// every check=status link (C15.3), with statuses the usable statuses. It
// returns the code to note, at most one, or, when the chain is counted
// (C15.4), the chain and status_times of the authority entry (§10.3) and
// whether some link has check=none.
func timeChecks(chain []*parsedDelegation, statuses []*parsedStatus, judge *keyJudge, at string) (ids []string, times []*string, unchecked bool, code string) {
	leaf := chain[len(chain)-1]
	if at < leaf.notBefore {
		return nil, nil, false, EAuthorityNotYetValid
	}
	if at >= leaf.notAfter {
		return nil, nil, false, EAuthorityExpired
	}
	// C15.2. Only the root issuer can be a did:warded: every audience is a
	// did:key, and C11 makes each later issuer the previous audience.
	if root := chain[0].issuer; identity.IsWarded(root) {
		if code := judge.freshCode(root); code != "" {
			return nil, nil, false, code
		}
	}
	ids, times = make([]string, len(chain)), make([]*string, len(chain))
	for i, d := range chain {
		ids[i] = d.id
		if !d.checkStatus {
			unchecked = true
			continue
		}
		t, fresh := freshness(d, statuses, at)
		if !fresh {
			return nil, nil, false, ERevocationStale
		}
		times[i] = &t
	}
	return ids, times, unchecked, ""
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

// attenuates is the C12 check for one parent/child pair (RFC-0003 §7,
// §10.2), kinds, servers and resources included (§7.8). C12 is a group
// with one code: the order of its clauses does not change the outcome.
func attenuates(p, c *parsedDelegation) bool {
	// The kind of a chain is the kind of its root.
	if p.isResource() != c.isResource() {
		return false
	}
	if !subset(c.actions, p.actions) {
		return false
	}
	if p.roles != nil && (c.roles == nil || !subset(c.roles, p.roles)) {
		return false
	}
	if p.servers != nil && (c.servers == nil || !subset(c.servers, p.servers)) {
		return false
	}
	if p.resources != nil && (c.resources == nil || !subset(c.resources, p.resources)) {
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
// agreement: a consent leaf (RFC-0003 §7.8), its actions, roles and
// caveats, the root rule of amendments and resolutions (§7.3), and the
// rule that no link audience is a participant.
func (c *chainContext) inScope(chain []*parsedDelegation, participant, role string) bool {
	leaf := chain[len(chain)-1]
	// A resource delegation never makes a consent count (RFC-0003 §7.8).
	if leaf.isResource() {
		return false
	}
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
// (RFC-0003 §9) among the usable statuses of c.
func (c *chainContext) freshness(d *parsedDelegation) (string, bool) {
	return freshness(d, c.statuses, c.at)
}

// freshness reports whether link d (check=status) is fresh at at among
// the usable statuses (RFC-0003 §9) and, if so, the greatest issued_at
// among those that make it fresh (RFC-0003 §10.3).
func freshness(d *parsedDelegation, statuses []*parsedStatus, at string) (string, bool) {
	best, fresh := "", false
	lower := canonical.Secs(at) - d.maxAge // may be negative
	for _, st := range statuses {
		if st.issuer != d.issuer || !st.active[d.id] || st.issuedAt > at {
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
