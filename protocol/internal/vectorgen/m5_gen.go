// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"crypto/sha256"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/request"
)

// Resource identifiers of the M5 vectors (testvectors/README.md,
// "Required coverage for M5"): two identifiers of bob's chat and one of
// charlie's, as the warded-mcp profile writes them. The verifier gives
// them no meaning.
const (
	resR1 = "wa:12025550101@s.whatsapp.net"
	resR2 = "wa:184467440737095@lid"
	resR3 = "wa:12025550103@s.whatsapp.net"
)

// Fixed times of the request baseline (2026-12-10).
const (
	rqNB  = "2026-12-10T09:00:00Z" // resource delegation not_before; status issued_at
	rqNA  = "2026-12-10T10:00:00Z" // resource delegation not_after (one hour)
	rqIss = "2026-12-10T09:02:00Z" // request issued_at
	rqExp = "2026-12-10T09:07:00Z" // request expires_at (300 s later)
	rqAt  = "2026-12-10T09:03:00Z" // verification time
	rqAge = 3600                   // resource delegation max_age

	// The consent delegation of agent-a used beside the resource
	// delegation (the single revoke, the bound agreements): a window of
	// one day around the baseline.
	rqCNB = "2026-12-10T00:00:00Z"
	rqCNA = "2026-12-11T00:00:00Z"
)

// Actions of the warded-mcp profile used by the vectors (opaque to the
// verifier).
const (
	actRead   = "msg.read"
	actSend   = "msg.send"
	actDelete = "msg.delete"
)

// m5Names are the identities added by M5: two resource servers, which
// sign nothing. They are listed in keys.json after the M1–M4 names.
var m5Names = []string{"server-g", "server-h"}

// reqVector is one request vector (testvectors/README.md, "Request vector
// descriptor (M5)").
type reqVector struct {
	name       string
	desc       string
	category   string
	invariants []string
	at         string
	bundle     []byte
	exp        reqExpected
	history    vecHistory
	usageError bool // no result is expected (exp is unset)
}

// reqExpected is the result object of RFC-0007 §9.2, written by hand. Its
// members are in the order of the verifier's result.
type reqExpected struct {
	Verdict              string        `json:"verdict"`
	Error                *string       `json:"error"`
	RequestID            *string       `json:"request_id"`
	Owner                *string       `json:"owner"`
	Agent                *string       `json:"agent"`
	Server               *string       `json:"server"`
	Action               *string       `json:"action"`
	Resource             *string       `json:"resource"`
	Resources            []string      `json:"resources"`
	Args                 *string       `json:"args"`
	Authority            *reqAuthority `json:"authority"`
	DelegationRevocation *string       `json:"delegation_revocation"`
	KeyRevocation        string        `json:"key_revocation"`
	Identities           []idReport    `json:"identities"`
	KeyBasis             []basisEntry  `json:"key_basis"`
	KeyFreshness         []freshEntry  `json:"key_freshness"`
	KeySnapshots         []string      `json:"key_snapshots"`
	Agreement            *agrSummary   `json:"agreement"`
}

// reqAuthority is the authority member of a request result.
type reqAuthority struct {
	Chain       []string  `json:"chain"`
	StatusTimes []*string `json:"status_times"`
}

// agrSummary is the agreement summary of a request result: the verdict,
// error, version_id, window and key_snapshots of the embedded RFC-0004 run.
type agrSummary struct {
	Verdict      *string  `json:"verdict"`
	Error        *string  `json:"error"`
	VersionID    *string  `json:"version_id"`
	Window       *string  `json:"window"`
	KeySnapshots []string `json:"key_snapshots"`
}

// Argument states (RFC-0007 Q5).
const (
	argsVerified    = "verified"
	argsUndisclosed = "undisclosed"
	argsNone        = "none"
)

// expReqInvalid is an INVALID request result: every field null except
// verdict, error and key_revocation "unsupported" (RFC-0007 §9.2).
func expReqInvalid(code string) reqExpected {
	return reqExpected{Verdict: "INVALID", Error: ptr(code), KeyRevocation: keyRevocation}
}

// expReqHalt is the result of a run halted at QB1: as INVALID, with
// verdict INDETERMINATE and error E_UNSUPPORTED_SPEC.
func expReqHalt() reqExpected {
	return reqExpected{Verdict: "INDETERMINATE", Error: ptr("E_UNSUPPORTED_SPEC"), KeyRevocation: keyRevocation}
}

// reqOf is the result of a run that neither halted nor failed, for the
// request payload p, with the arguments state args: verdict VALID;
// request_id, agent, server, action and resource from p; identities and
// key_basis []; the chain neither resolved nor counted. The modifiers
// below complete it. request_id is an identifier, computed with the
// request package; every other field is copied from the payload the
// vector builds.
func reqOf(p canonical.Value, args string) reqExpected {
	str := func(name string) *string {
		v, ok := p.Get(name)
		if !ok {
			return nil
		}
		return ptr(v.Str)
	}
	return reqExpected{Verdict: "VALID", RequestID: ptr(request.RequestID(p)), Agent: str("issuer"), Server: str("server"),
		Action: str("action"), Resource: str("resource"), Args: ptr(args), KeyRevocation: keyRevocation,
		Identities: []idReport{}, KeyBasis: []basisEntry{}}
}

// indet returns e as INDETERMINATE with the first noted code.
func (e reqExpected) indet(code string) reqExpected {
	e.Verdict = "INDETERMINATE"
	e.Error = ptr(code)
	return e
}

// owned returns e with the chain resolved: owner and the leaf's
// resources, in the order of its bytes.
func (e reqExpected) owned(owner string, resources ...string) reqExpected {
	e.Owner = ptr(owner)
	e.Resources = append([]string{}, resources...)
	return e
}

// counted returns e with the chain counted: delegation_revocation dr and
// the authority entry.
func (e reqExpected) counted(dr string, chain []string, st []*string) reqExpected {
	e.DelegationRevocation = ptr(dr)
	e.Authority = &reqAuthority{Chain: append([]string{}, chain...), StatusTimes: append([]*string{}, st...)}
	return e
}

// keys returns e with key_revocation kr, the identity reports ids and the
// key_basis entries bs, each sorted as RFC-0002 §7.5 requires.
func (e reqExpected) keys(kr string, ids []idReport, bs ...basisEntry) reqExpected {
	e.KeyRevocation = kr
	e.Identities = reports(ids...)
	e.KeyBasis = bases(bs...)
	return e
}

// bound returns e with the agreement summary s.
func (e reqExpected) bound(s agrSummary) reqExpected {
	e.Agreement = &s
	return e
}

// summary is an agreement summary; "" is null. Its key_snapshots is unset:
// snaps writes it, or defaultSummarySnapshots.
func summary(verdict, code, vid, window string) agrSummary {
	p := func(s string) *string {
		if s == "" {
			return nil
		}
		return ptr(s)
	}
	return agrSummary{Verdict: p(verdict), Error: p(code), VersionID: p(vid), Window: p(window)}
}

// rqNonce is a fixed nonce of n bytes for a label (SHA-256 output,
// repeated as needed).
func rqNonce(label string, n int) []byte {
	var out []byte
	for i := 0; len(out) < n; i++ {
		s := sha256.Sum256([]byte("warded test vector request nonce: " + label + string(rune('a'+i))))
		out = append(out, s[:]...)
	}
	return out[:n]
}

// rqSalt is the fixed salt of the arguments objects (a b64url string, as
// the warded-mcp profile writes it).
var rqSalt = identity.EncodeB64URL(nonce("request arguments salt"))

// sendArgs is the arguments object of a send: a salt and the text.
func sendArgs(text string) canonical.Value {
	return canonical.Object(canonical.M("salt", S(rqSalt)), canonical.M("text", S(text)))
}

// rdel is the baseline resource delegation from issuer to audience (test
// identity names): actions [msg.read, msg.send], servers [server-g],
// resources [R1, R2], delegate 0, the window rqNB to rqNA, check=status
// with max_age 3600 (testvectors/README.md, M5 baseline).
func (g *gen) rdel(issuer, audience, label string) authority.Delegation {
	return authority.Delegation{
		Issuer: g.did(issuer), Audience: g.did(audience), Nonce: nonce("resource delegation " + label),
		Actions: []string{actRead, actSend}, Servers: []string{g.did("server-g")}, Resources: []string{resR1, resR2},
		Delegate: 0, NotBefore: rqNB, NotAfter: rqNA, Check: authority.CheckStatus, MaxAge: rqAge,
	}
}

// cdel is the consent delegation of the M5 vectors from issuer to
// audience: actions [agreement.consent], roles [resource-owner],
// counterparties [bob], delegate 0, the window rqCNB to rqCNA,
// check=status with max_age 3600.
func (g *gen) cdel(issuer, audience, label string) authority.Delegation {
	return authority.Delegation{
		Issuer: g.did(issuer), Audience: g.did(audience), Nonce: nonce("consent delegation " + label),
		Actions: []string{authority.ActionConsent}, Roles: []string{"resource-owner"}, Counterparties: []string{g.did("bob")},
		Delegate: 0, NotBefore: rqCNB, NotAfter: rqCNA, Check: authority.CheckStatus, MaxAge: rqAge,
	}
}

// signReq signs a request payload with the key of the named identity.
func (g *gen) signReq(p canonical.Value, signer string) canonical.Value {
	return request.SignRequest(p, g.actors[signer].sk)
}

// rqSpec is the content of a request bundle; nil statuses and key events
// are absent, nil args and agreement too.
type rqSpec struct {
	env   canonical.Value
	args  *canonical.Value
	dels  []canonical.Value
	stats []canonical.Value
	kes   []canonical.Value
	cps   []canonical.Value // witness_checkpoints; nil omits the member
	agr   *canonical.Value
}

func (s rqSpec) value() canonical.Value {
	return request.Bundle{Request: s.env, Args: s.args, Delegations: s.dels, Revocations: s.stats, KeyEvents: s.kes,
		WitnessCheckpoints: s.cps, Agreement: s.agr}.Value()
}

func (s rqSpec) bytes() []byte { return pretty(s.value()) }

// vp returns a pointer to a copy of v.
func vp(v canonical.Value) *canonical.Value { return &v }

// rqShared holds the objects shared by the request/ and agreement/
// vectors of M5: the baseline resource delegation of agent-a, the consent
// delegation of agent-a, alice's status listing the first as active, and
// the single revoke (MVP steps 12–13): one alice status revoking both.
type rqShared struct {
	res, con     link
	resSt, conSt canonical.Value // alice's statuses listing each as active, issued at rqNB
	revokeBoth   canonical.Value // alice's status revoking both, issued at 09:01
	revokeBothAt string
}

func (g *gen) shared() rqShared {
	var s rqShared
	s.res = g.link(g.rdel("alice", "agent-a", "baseline"))
	s.con = g.link(g.cdel("alice", "agent-a", "agent-a"))
	s.resSt = g.status("alice", rqNB, []string{s.res.id}, nil)
	s.conSt = g.status("alice", rqNB, []string{s.con.id}, nil)
	s.revokeBothAt = "2026-12-10T09:01:00Z"
	s.revokeBoth = g.status("alice", s.revokeBothAt, nil, sortedIDs([]string{s.con.id, s.res.id}))
	return s
}

// rqAgr is the reference two-party agreement (twoParty) between owner
// (resource-owner) and counterparty, with a nonce fixed by label; when
// nb is not "", its validity is nb to na.
func (g *gen) rqAgr(label, owner, counterparty, nb, na string) agreement.Agreement {
	a := g.wardedAgr("request "+label, owner, counterparty)
	if nb != "" {
		a.Validity = &agreement.Validity{NotBefore: nb, NotAfter: na}
	}
	return a
}
