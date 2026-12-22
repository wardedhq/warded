// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/request"
)

// fixedRequestID and fixedArgsDigest are the request_id of the baseline
// request and the digest of its arguments object, written here literally
// so that any change to warded/v1/request-id, warded/v1/request-args or
// canonicalization breaks the generator (and the fixed request id
// vector).
const (
	fixedRequestID  = "sha256:9cc49c43a15ae5768691b9939afaad13c5bd6fc302315136cad97b14380c686b"
	fixedArgsDigest = "sha256:4fddee9fd63703a5c067b7e4999e7f3e603aee00fc39eed8d8cb6b69d1de58ce"
)

// reqBuilder holds the request baseline (testvectors/README.md,
// "Required coverage for M5") and collects the request vectors.
type reqBuilder struct {
	g  *gen
	vs []reqVector
	sh rqShared

	alice, agentA, agentB, serverG, serverH, bob string

	args canonical.Value // the baseline arguments object
	q    request.Request // the baseline request
	p    canonical.Value // its payload
	base rqSpec          // the baseline bundle

	baseValid reqExpected // the baseline result

	kept map[string]keptVector // vectors repeated as permutation twins
}

// keptVector is a vector whose bundle twins() repeats with its
// delegations, revocations and key events in reverse order.
type keptVector struct {
	s   rqSpec
	exp reqExpected
}

// keep records the bundle and result of the vector name for twins().
func (r *reqBuilder) keep(name string, s rqSpec, exp reqExpected) {
	r.kept[name] = keptVector{s: s, exp: exp}
}

func (g *gen) newReqBuilder() *reqBuilder {
	r := &reqBuilder{g: g, sh: g.shared(), kept: map[string]keptVector{}}
	r.alice, r.agentA, r.agentB = g.did("alice"), g.did("agent-a"), g.did("agent-b")
	r.serverG, r.serverH, r.bob = g.did("server-g"), g.did("server-h"), g.did("bob")
	r.args = sendArgs("Hello Bob")
	r.q = request.Request{Issuer: r.agentA, Server: r.serverG, Action: actSend, Resource: resR1,
		Args: request.ArgsDigest(r.args), Authority: r.sh.res.id, Nonce: rqNonce("baseline", 32), IssuedAt: rqIss, ExpiresAt: rqExp}
	r.p = r.q.Value()
	r.base = rqSpec{env: g.signReq(r.p, "agent-a"), args: vp(r.args), dels: vals(r.sh.res.env), stats: vals(r.sh.resSt)}
	r.baseValid = r.valid(r.p, argsVerified)
	return r
}

func (r *reqBuilder) addAt(name, category, at, desc string, inv []string, bundle []byte, exp reqExpected) {
	r.vs = append(r.vs, reqVector{name: name, desc: desc, category: category, invariants: inv, at: at, bundle: bundle, exp: exp})
}

func (r *reqBuilder) add(name, category, desc string, inv []string, bundle []byte, exp reqExpected) {
	r.addAt(name, category, rqAt, desc, inv, bundle, exp)
}

// valid is the VALID result of request payload p under the baseline
// chain: owner alice, resources [R1, R2], chain [baseline], fresh.
func (r *reqBuilder) valid(p canonical.Value, args string) reqExpected {
	return reqOf(p, args).owned(r.alice, resR1, resR2).counted("fresh", []string{r.sh.res.id}, times(rqNB))
}

// req returns the baseline request modified by mod.
func (r *reqBuilder) req(mod func(*request.Request)) request.Request {
	q := r.q
	q.Nonce = append([]byte{}, r.q.Nonce...)
	if mod != nil {
		mod(&q)
	}
	return q
}

// with returns the baseline bundle with the request q, signed by agent-a.
func (r *reqBuilder) with(q request.Request) rqSpec {
	s := r.base
	s.env = r.g.signReq(q.Value(), "agent-a")
	return s
}

// withP returns the baseline bundle with the request payload p, signed by
// agent-a.
func (r *reqBuilder) withP(p canonical.Value) rqSpec {
	s := r.base
	s.env = r.g.signReq(p, "agent-a")
	return s
}

// leafReq returns the baseline request naming the leaf id.
func (r *reqBuilder) leafReq(id string) request.Request {
	return r.req(func(q *request.Request) { q.Authority = id })
}

// chainN builds a chain of n resource links from alice whose leaf has
// agent-a as audience, the audiences alternating between agent-a and
// agent-b; link i has delegate min(7, n-1-i). Each link has the baseline
// caveats, modified by mod(i, d). sts are one status per issuer
// (issued at rqNB) listing the links it issued as active, in the order
// of the issuers' first link.
func (r *reqBuilder) chainN(n int, label string, mod func(int, *authority.Delegation)) ([]link, []canonical.Value) {
	ds := make([]authority.Delegation, n)
	issuers := make([]string, n)
	issuer := "alice"
	for i := 0; i < n; i++ {
		aud := "agent-b"
		if (n-1-i)%2 == 0 {
			aud = "agent-a"
		}
		d := r.g.rdel(issuer, aud, fmt.Sprintf("%s link %d", label, i+1))
		d.Delegate = int64(min(7, n-1-i))
		if mod != nil {
			mod(i, &d)
		}
		ds[i] = d
		issuers[i] = issuer
		issuer = aud
	}
	ls := r.g.chain(ds...)
	var order []string
	byIssuer := map[string][]string{}
	for i, l := range ls {
		if _, ok := byIssuer[issuers[i]]; !ok {
			order = append(order, issuers[i])
		}
		byIssuer[issuers[i]] = append(byIssuer[issuers[i]], l.id)
	}
	var sts []canonical.Value
	for _, is := range order {
		sts = append(sts, r.g.status(is, rqNB, byIssuer[is], nil))
	}
	return ls, sts
}

// chain2 is the two-link chain alice -> agent-b -> agent-a: the root
// (delegate 1) has servers [server-g, server-h] and resources [R1, R2,
// R3], the leaf servers [server-g], actions [msg.send] and resources
// [R1]; modR and modL modify them. sts are alice's status listing the
// root and agent-b's listing the leaf as active, issued at rqNB.
func (r *reqBuilder) chain2(label string, modR, modL func(*authority.Delegation)) ([]link, []canonical.Value) {
	root := r.g.rdel("alice", "agent-b", label+" root")
	root.Delegate = 1
	root.Servers = []string{r.serverG, r.serverH}
	root.Resources = []string{resR1, resR2, resR3}
	leaf := r.g.rdel("agent-b", "agent-a", label+" leaf")
	leaf.Actions = []string{actSend}
	leaf.Resources = []string{resR1}
	if modR != nil {
		modR(&root)
	}
	if modL != nil {
		modL(&leaf)
	}
	ls := r.g.chain(root, leaf)
	return ls, vals(r.g.status("alice", rqNB, []string{ls[0].id}, nil), r.g.status("agent-b", rqNB, []string{ls[1].id}, nil))
}

// one returns a one-link chain from issuer to agent-a with the baseline
// caveats modified by mod, and the issuer's status listing it as active
// (issued at rqNB).
func (r *reqBuilder) one(issuer, label string, mod func(*authority.Delegation)) (link, canonical.Value) {
	d := r.g.rdel(issuer, "agent-a", label)
	if mod != nil {
		mod(&d)
	}
	l := r.g.link(d)
	return l, r.g.status(issuer, rqNB, []string{l.id}, nil)
}

// requestVectors returns the request vectors (testvectors/README.md,
// "Required coverage for M5"). Every expected result is written by hand
// from RFC-0007 §8–§9, RFC-0003 §8–§10, RFC-0004 §8–§9 and RFC-0002 §7;
// only identifiers are computed (request_id, delegation_id, version_id,
// event_id and did:warded identifiers).
func (g *gen) requestVectors() []reqVector {
	r := g.newReqBuilder()
	r.baselines()
	r.requestRules()
	r.bundleRules()
	r.chainRules()
	r.revocationRules()
	r.timeRules()
	r.bindingRules()
	r.wardedOwners()
	r.everyCode()
	r.orderRules()
	r.limitRules()
	r.twins()
	r.gatewayOwners()
	r.continuity()
	r.witnesses()
	r.histories()
	r.crosses()
	r.review()
	r.boundSnapshots()
	for i := range r.vs {
		if !r.vs[i].usageError {
			defaultReqFreshness(&r.vs[i].exp, r.vs[i].history.with(r.vs[i].bundle), "request "+r.vs[i].name)
			defaultSnapshots(&r.vs[i].exp.KeySnapshots, r.vs[i].exp.Identities, r.vs[i].history, "request "+r.vs[i].name)
			defaultSummarySnapshots(&r.vs[i].exp, r.vs[i].history, "request "+r.vs[i].name)
		}
	}
	return r.vs
}

// ----------------------------------------------------------------------
// Valid baselines
// ----------------------------------------------------------------------

func (r *reqBuilder) baselines() {
	g := r.g
	inv := func(ids ...string) []string { return ids }

	r.add("valid-send", "valid",
		"RFC-0007 §8, §9.2: the baseline. A one-link chain: a resource delegation from alice to agent-a (a root, delegate 0) with actions [msg.read, msg.send], servers [server-g], resources [R1, R2] (R1 = wa:12025550101@s.whatsapp.net, R2 = wa:184467440737095@lid), a window of one hour from 2026-12-10T09:00:00Z and check=status with max_age 3600, listed as active by an alice status issued at 2026-12-10T09:00:00Z; a request by agent-a to server-g, action msg.send, resource R1, issued at 09:02:00Z, expiring 300 s later, whose arguments object {salt, text} is disclosed. VALID at 09:03:00Z: owner alice, resources [R1, R2], args verified, chain [root], status_times [09:00:00Z], delegation_revocation fresh, key_revocation unsupported, identities and key_basis [], agreement null.",
		inv("NEG-003", "NEG-005", "NEG-010"), r.base.bytes(), r.baseValid)

	// A set operation: no resource.
	readArgs := canonical.Object(canonical.M("salt", S(rqSalt)), canonical.M("limit", canonical.Int(20)))
	readQ := r.req(func(q *request.Request) { q.Action = actRead; q.Resource = ""; q.Args = request.ArgsDigest(readArgs) })
	s := r.with(readQ)
	s.args = vp(readArgs)
	r.add("valid-read-set", "valid",
		"RFC-0007 §4.3, §9.2: a request without resource (action msg.read, a set operation; arguments {salt, limit}). VALID; resource null; resources [R1, R2], the leaf's list in the order of its bytes: the operation concerns that set (RFC-0007 §11.6).",
		inv("NEG-005"), s.bytes(), r.valid(readQ.Value(), argsVerified))
	revL, revSt := r.one("alice", "resources R2 R1", func(d *authority.Delegation) { d.Resources = []string{resR2, resR1} })
	readRev := readQ
	readRev.Authority = revL.id
	s = r.with(readRev)
	s.args, s.dels, s.stats = vp(readArgs), vals(revL.env), vals(revSt)
	r.add("valid-read-set-order", "valid",
		"RFC-0007 §9.2: as valid-read-set under a leaf listing resources [R2, R1]. VALID; resources [R2, R1]: the result keeps the order of the leaf's bytes.",
		inv(), s.bytes(), reqOf(readRev.Value(), argsVerified).owned(r.alice, resR2, resR1).counted("fresh", []string{revL.id}, times(rqNB)))

	noArgs := r.req(func(q *request.Request) { q.Args = "" })
	s = r.with(noArgs)
	s.args = nil
	r.add("valid-args-none", "valid",
		"RFC-0007 Q5 step 3: a request without args and a bundle without args. VALID; args none.",
		inv(), s.bytes(), r.valid(noArgs.Value(), argsNone))
	s = r.base
	s.args = nil
	r.add("valid-args-undisclosed", "valid",
		"RFC-0007 Q5 step 3, §11.3: the baseline request (with its args digest) in a bundle that does not disclose the arguments object. VALID; args undisclosed: the server checks the digest against the arguments of the operation it executes.",
		inv(), s.bytes(), r.valid(r.p, argsUndisclosed))

	noneL, _ := r.one("alice", "check none", func(d *authority.Delegation) {
		d.Check, d.MaxAge, d.NotAfter = authority.CheckNone, 0, "2026-12-11T09:00:00Z"
	})
	noneQ := r.leafReq(noneL.id)
	s = r.with(noneQ)
	s.dels, s.stats = vals(noneL.env), nil
	r.add("valid-check-none", "valid",
		"RFC-0003 §4.1, C15, RFC-0007 §9.2: the leaf has check=none and a window of 86400 s (09:00:00Z to the next day 09:00:00Z); the bundle has no revocations member. VALID; delegation_revocation unchecked; status_times [null].",
		inv("NEG-010"), s.bytes(), reqOf(noneQ.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("unchecked", []string{noneL.id}, times("")))

	ls, sts := r.chain2("two-link", nil, nil)
	twoQ := r.leafReq(ls[1].id)
	s = r.with(twoQ)
	s.dels, s.stats = envs(ls), sts
	twoExp := reqOf(twoQ.Value(), argsVerified).owned(r.alice, resR1).counted("fresh", ids(ls), times(rqNB, rqNB))
	r.add("valid-two-link", "valid",
		"RFC-0007 C10–C12, §9.2: a two-link chain alice -> agent-b -> agent-a: the root (delegate 1) grants servers [server-g, server-h], actions [msg.read, msg.send] and resources [R1, R2, R3]; the leaf narrows them to servers [server-g], actions [msg.send] and resources [R1]; alice and agent-b each list their link as active. VALID; owner alice; resources [R1]; authority.chain [root, leaf], status_times both 09:00:00Z.",
		inv("NEG-005"), s.bytes(), twoExp)
	r.keep("valid-two-link", s, twoExp)

	unusedRes, unusedResSt := func() (link, canonical.Value) {
		d := g.rdel("bob", "agent-b", "unused")
		d.Servers, d.Resources = []string{r.serverH}, []string{resR3}
		l := g.link(d)
		return l, g.status("bob", rqNB, []string{l.id}, nil)
	}()
	unusedCon := g.link(func() authority.Delegation {
		d := g.cdel("charlie", "agent-c", "unused")
		d.Roles = []string{"participant"}
		return d
	}())
	s = r.base
	s.dels = vals(unusedCon.env, r.sh.res.env, unusedRes.env)
	s.stats = vals(g.status("charlie", rqNB, []string{unusedCon.id}, nil), r.sh.resSt, unusedResSt)
	r.add("valid-unused-elements", "valid",
		"RFC-0007 §8.5, RFC-0004 §8.5: the baseline with, beside the chain, an unused consent delegation (charlie -> agent-c) and an unused resource delegation (bob -> agent-b, servers [server-h], resources [R3]), each valid and listed as active by a fresh status of its issuer. Both are fully validated and take no part in the chain. VALID, exactly the result of valid-send (the request is unchanged).",
		inv(), s.bytes(), r.baseValid)

	shared := g.status("alice", rqNB, []string{r.sh.con.id, r.sh.res.id}, nil)
	s = r.base
	s.dels, s.stats = vals(r.sh.res.env, r.sh.con.env), vals(shared)
	r.add("valid-shared-status", "valid",
		"RFC-0003 §5.1, RFC-0007 §8.5: one alice status (issued at 09:00:00Z) lists both alice's consent delegation to agent-a (actions [agreement.consent], unused here) and the baseline resource delegation as active: a status does not distinguish kinds. VALID, the baseline result.",
		inv("NEG-010"), s.bytes(), r.baseValid)

	wServer := g.did("bob-w")
	wsL, wsSt := r.one("alice", "did:warded server", func(d *authority.Delegation) { d.Servers = []string{wServer} })
	wsQ := r.req(func(q *request.Request) { q.Authority = wsL.id; q.Server = wServer })
	s = r.with(wsQ)
	s.dels, s.stats = vals(wsL.env), vals(wsSt)
	r.add("valid-server-did-warded", "valid",
		fmt.Sprintf("RFC-0007 §4.1, Q1, QS: the server is the did:warded identifier %s (bob-w's), granted in servers. Servers are checked for syntax only and only compared: no key events are needed for it, and it is not judged. VALID; identities [].", wServer),
		inv(), s.bytes(), reqOf(wsQ.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("fresh", []string{wsL.id}, times(rqNB)))

	longRes := "abcdefghijklmnop:" + "v:" + strings.Repeat("x", 254)
	lrL, lrSt := r.one("alice", "long resource", func(d *authority.Delegation) { d.Resources = []string{longRes} })
	lrQ := r.req(func(q *request.Request) { q.Authority = lrL.id; q.Resource = longRes })
	s = r.with(lrQ)
	s.dels, s.stats = vals(lrL.env), vals(lrSt)
	r.add("valid-resource-bounds", "valid",
		"RFC-0007 §4.1, RFC-0003 §4.1: a resource identifier with a scheme of 16 characters (abcdefghijklmnop) and a value of 256 bytes that contains a further colon (v: and 254 x), granted and requested. VALID.",
		inv(), s.bytes(), reqOf(lrQ.Value(), argsVerified).owned(r.alice, longRes).counted("fresh", []string{lrL.id}, times(rqNB)))

	rid, dig := request.RequestID(r.p), request.ArgsDigest(r.args)
	if rid != fixedRequestID || dig != fixedArgsDigest {
		panic("vectorgen: baseline request_id or args digest changed: " + rid + " " + dig)
	}
	r.add("fixed-request-id", "valid",
		fmt.Sprintf("RFC-0007 §6 (fixed identifiers): the bundle of valid-send. The request payload, in canonical form, is %s; its request_id, hashref(\"warded/v1/request-id\", payload), is %s. The arguments object is %s; its digest, hashref(\"warded/v1/request-args\", object), is %s. Any change to either tag or to canonicalization breaks this vector.",
			canonical.Encode(r.p), rid, canonical.Encode(r.args), dig),
		inv(), r.base.bytes(), r.baseValid)
}

// ----------------------------------------------------------------------
// Request (Q1–Q5)
// ----------------------------------------------------------------------

func (r *reqBuilder) requestRules() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	schema := func(name, what string, p canonical.Value) {
		r.add(name, "invalid", "RFC-0007 Q1, §4.1: "+what+" (E_SCHEMA).", inv(), r.withP(p).bytes(), expReqInvalid("E_SCHEMA"))
	}
	schema("schema-unknown-member", "the request payload has an extra member extra", set(r.p, "extra", S("x")))
	for _, m := range []string{"type", "spec", "issuer", "server", "action", "authority", "nonce", "issued_at", "expires_at"} {
		schema("schema-missing-"+strings.ReplaceAll(m, "_", "-"), "the request payload has no "+m+" member", del(r.p, m))
	}
	schema("schema-type-wrong", `the request type is "warded.delegation"`, set(r.p, "type", S(authority.TypeDelegation)))
	schema("schema-spec-0-6", `the request spec is "warded/0.6" inside a warded/0.8 request bundle (not a halt: only the bundle spec halts)`, set(r.p, "spec", S("warded/0.6")))
	schema("schema-spec-0-9", `the request spec is "warded/0.9" inside a warded/0.8 request bundle (not a halt)`, set(r.p, "spec", S("warded/0.9")))
	schema("schema-issuer-did-warded", "the request issuer is a did:warded (alice-w's identifier): the agent is a key", set(r.p, "issuer", S(g.did("alice-w"))))
	r.add("schema-signature-key-did-warded", "invalid", "RFC-0007 Q1, §4.2: the request's signature.key is a did:warded (bob-w's identifier) (E_SCHEMA).",
		inv(), r.base.withEnv(set(r.base.env, "signature.key", S(g.did("bob-w")))).bytes(), expReqInvalid("E_SCHEMA"))
	for _, a := range []string{"agreement", "agreement.consent", "agreement.x"} {
		schema("schema-action-"+strings.ReplaceAll(a, ".", "-"), fmt.Sprintf("the action %q is in the reserved agreement namespace", a), set(r.p, "action", S(a)))
	}
	schema("schema-action-trailing-newline", `the action "msg.send\n" (a trailing newline)`, set(r.p, "action", S("msg.send\n")))
	schema("schema-action-uppercase", `the action "msg.Send" (an uppercase letter)`, set(r.p, "action", S("msg.Send")))
	for _, b := range badResources() {
		schema("schema-resource-"+b.name, "the resource "+b.what, set(r.p, "resource", S(b.value)))
	}
	schema("schema-args-not-hashref", `args is "sha1:" followed by 40 hex digits, not a hashref`, set(r.p, "args", S("sha1:"+strings.Repeat("ab", 20))))
	schema("schema-authority-not-hashref", "authority is the leaf's delegation_id with its hex digits in upper case, not a hashref", set(r.p, "authority", S("sha256:"+strings.ToUpper(strings.TrimPrefix(r.sh.res.id, "sha256:")))))
	schema("schema-agreement-not-hashref", `agreement is "agreement-v1", not a hashref`, set(r.p, "agreement", S("agreement-v1")))
	schema("schema-nonce-15", "the nonce decodes to 15 bytes", set(r.p, "nonce", S(identity.EncodeB64URL(rqNonce("nonce 15", 15)))))
	schema("schema-nonce-65", "the nonce decodes to 65 bytes", set(r.p, "nonce", S(identity.EncodeB64URL(rqNonce("nonce 65", 65)))))
	schema("schema-lifetime-0", "expires_at equals issued_at (a lifetime of 0 s)", set(r.p, "expires_at", S(rqIss)))
	schema("schema-lifetime-minus-1", "expires_at is 1 s before issued_at (a lifetime of -1 s)", set(r.p, "expires_at", S("2026-12-10T09:01:59Z")))
	schema("schema-lifetime-301", "expires_at is 301 s after issued_at", set(r.p, "expires_at", S("2026-12-10T09:07:01Z")))
	schema("schema-signed-at", "the request payload has a signed_at member (a request has none: issued_at is its declared signing time)", set(r.p, "signed_at", S(rqIss)))
	schema("schema-null-value", "the resource member is null (absent and null are not the same)", set(r.p, "resource", canonical.Null()))

	// Accepted bounds.
	bound := func(name, desc, at string, mod func(*request.Request)) {
		q := r.req(mod)
		r.addAt(name, "valid", at, desc, inv(), r.with(q).bytes(), r.valid(q.Value(), argsVerified))
	}
	bound("bound-nonce-16", "RFC-0007 §4.1: a nonce of 16 bytes (the minimum). VALID.", rqAt,
		func(q *request.Request) { q.Nonce = rqNonce("nonce 16", 16) })
	bound("bound-nonce-64", "RFC-0007 §4.1: a nonce of 64 bytes (the maximum). VALID.", rqAt,
		func(q *request.Request) { q.Nonce = rqNonce("nonce 64", 64) })
	bound("bound-lifetime-1", "RFC-0007 §4.1, QT: a lifetime of 1 s (issued at 09:02:00Z, expiring at 09:02:01Z), verified at 09:02:00Z. VALID.", rqIss,
		func(q *request.Request) { q.ExpiresAt = "2026-12-10T09:02:01Z" })
	bound("bound-lifetime-300", "RFC-0007 §4.1, QT: a lifetime of 300 s (the maximum: issued at 09:01:00Z, expiring at 09:06:00Z), verified at 09:03:00Z. VALID.", rqAt,
		func(q *request.Request) { q.IssuedAt, q.ExpiresAt = "2026-12-10T09:01:00Z", "2026-12-10T09:06:00Z" })

	// Q2.
	rejected := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	rejP := set(r.p, "issuer", S(rejected))
	r.add("q2-issuer-key-rejected", "adversarial",
		fmt.Sprintf("RFC-0007 Q2, RFC-0002 §3.1 rules 5–6: the request issuer and signature.key are %s (RFC-0006 §6.5 entry 1, small order); E_KEY, before any signature operation.", identity.RejectedEncodings[0]),
		inv("NEG-003"), r.base.withEnv(agreement.Envelope(rejP, agreement.AlgEd25519, rejected, sigValue(r.base.env))).bytes(), expReqInvalid("E_KEY"))
	r.add("q2-signer-mismatch", "adversarial",
		"RFC-0007 Q2: the request names agent-a as issuer but is signed by agent-b (signature.key agent-b); E_SIGNER_MISMATCH.",
		inv("NEG-003"), r.base.withEnv(g.signReq(r.p, "agent-b")).bytes(), expReqInvalid("E_SIGNER_MISMATCH"))

	// Q3.
	algX := func(env canonical.Value) canonical.Value { return set(env, "signature.alg", S("X")) }
	r.add("q3-alg-x", "indeterminate",
		`RFC-0007 Q3, §8.9: the request's signature.alg is "X". Q4 is skipped and every other step runs: INDETERMINATE E_UNSUPPORTED_ALG, with every request field set, the chain resolved and counted (owner, resources, authority and delegation_revocation as for valid-send).`,
		inv(), r.base.withEnv(algX(r.base.env)).bytes(), r.baseValid.indet("E_UNSUPPORTED_ALG"))
	r3 := r.req(func(q *request.Request) { q.Resource = resR3 })
	r.add("q3-alg-x-scope", "adversarial",
		`RFC-0007 Q3, QS: as q3-alg-x with resource R3, which the leaf does not grant. The other steps run, and QS fails: INVALID E_SCOPE.`,
		inv("NEG-005"), r.base.withEnv(algX(g.signReq(r3.Value(), "agent-a"))).bytes(), expReqInvalid("E_SCOPE"))

	// Q4.
	r.add("q4-sig-s-equals-l", "adversarial",
		"RFC-0007 Q4, RFC-0006 §6.4 step 2: the request signature has S = L (not reduced); E_SIGNATURE_ENCODING.",
		inv(), r.base.withEnv(sigSL(r.base.env)).bytes(), expReqInvalid("E_SIGNATURE_ENCODING"))
	r.add("q4-sig-85-characters", "adversarial",
		"RFC-0007 Q4, RFC-0006 §6.4 step 1: the request signature value has 85 characters (it does not decode to 64 bytes); E_SIGNATURE_ENCODING.",
		inv(), r.base.withEnv(set(r.base.env, "signature.value", S(sigValue(r.base.env)[:85]))).bytes(), expReqInvalid("E_SIGNATURE_ENCODING"))
	r.add("q4-wrong-tag-delegation", "adversarial",
		`RFC-0006 §6.2, RFC-0007 Q4: agent-a signed the request payload under "warded/v1/delegation" instead of "warded/v1/request"; E_SIGNATURE.`,
		inv("NEG-009"), r.base.withEnv(g.signWithTag(authority.TagDelegation, r.p, "agent-a")).bytes(), expReqInvalid("E_SIGNATURE"))
	r.add("q4-wrong-tag-consent", "adversarial",
		`RFC-0006 §6.2, RFC-0007 Q4: agent-a signed the request payload under "warded/v1/consent" instead of "warded/v1/request"; E_SIGNATURE.`,
		inv("NEG-009"), r.base.withEnv(g.signWithTag(agreement.TagConsent, r.p, "agent-a")).bytes(), expReqInvalid("E_SIGNATURE"))
	r.add("q4-modified-after-signing", "adversarial",
		"RFC-0007 Q4: the request's action was changed from msg.send to msg.read after agent-a signed (the changed request is still in the leaf's scope); E_SIGNATURE.",
		inv("NEG-005"), r.base.withEnv(set(r.base.env, "payload.action", S(actRead))).bytes(), expReqInvalid("E_SIGNATURE"))

	// Q5.
	s := r.base
	s.args = vp(sendArgs("Hello Bop"))
	r.add("q5-args-text-differs", "adversarial",
		`RFC-0007 Q5 step 2: the disclosed arguments object's text ("Hello Bop") differs by one byte from the one digested ("Hello Bob"); E_REQUEST_ARGS.`,
		inv(), s.bytes(), expReqInvalid("E_REQUEST_ARGS"))
	otherTag := r.req(func(q *request.Request) { q.Args = canonical.HashRef(request.TagRequestID, r.args) })
	r.add("q5-args-other-tag", "adversarial",
		`RFC-0007 Q5 step 2, §6: the request's args is the digest of the disclosed object under the tag "warded/v1/request-id" instead of "warded/v1/request-args"; E_REQUEST_ARGS.`,
		inv("NEG-009"), r.with(otherTag).bytes(), expReqInvalid("E_REQUEST_ARGS"))
	s = r.base
	s.args = vp(canonical.Object(canonical.M("text", S("Hello Bob")), canonical.M("salt", S(rqSalt))))
	r.add("q5-args-reordered", "valid",
		"RFC-0007 Q5, §6: the disclosed arguments object has its members in another order (text, then salt); the digest is over the canonical form. VALID, args verified.",
		inv(), s.bytes(), r.baseValid)
	noArgs := r.req(func(q *request.Request) { q.Args = "" })
	r.add("q5-args-not-named", "adversarial",
		"RFC-0007 Q5 step 1: the bundle discloses an arguments object while the request has no args; E_SCHEMA (an object that the request does not name is refused, not carried along unseen).",
		inv(), r.with(noArgs).bytes(), expReqInvalid("E_SCHEMA"))
	agr := g.fullBundle(g.rqAgr("V", "alice", "bob", "", "").Value())
	s = r.base
	s.agr = vp(agr)
	r.add("q5-agreement-not-named", "adversarial",
		"RFC-0007 Q5 step 1: the bundle embeds an agreement bundle (alice and bob, VALID alone) while the request has no agreement; E_SCHEMA.",
		inv(), s.bytes(), expReqInvalid("E_SCHEMA"))

	// Arguments objects are not protocol objects.
	argsObj := func(name, what string, a canonical.Value) {
		q := r.req(func(q *request.Request) { q.Args = request.ArgsDigest(a) })
		s := r.with(q)
		s.args = vp(a)
		r.add(name, "valid", fmt.Sprintf("RFC-0007 §3, §6, Q5: the disclosed arguments object is %s (%s), with its matching digest. Arguments objects are not protocol objects. VALID, args verified.", canonical.Encode(a), what),
			inv(), s.bytes(), r.valid(q.Value(), argsVerified))
	}
	argsObj("args-null-member", "a member whose value is null", canonical.Object(canonical.M("salt", S(rqSalt)), canonical.M("text", canonical.Null())))
	argsObj("args-empty-object", "the empty object", canonical.Object())
	argsObj("args-nested-repeated", "nested arrays with repeated elements", canonical.Object(canonical.M("salt", S(rqSalt)),
		canonical.M("list", canonical.Array(canonical.Int(1), canonical.Int(1), canonical.Array(canonical.Int(2), canonical.Int(2))))))
}

// badResource is an invalid resource identifier (RFC-0007 §4.1).
type badResource struct{ name, what, value string }

func badResources() []badResource {
	return []badResource{
		{"uppercase-scheme", `"WA:12025550101@s.whatsapp.net" (an uppercase scheme)`, "WA:12025550101@s.whatsapp.net"},
		{"scheme-17", "with a scheme of 17 characters", "abcdefghijklmnopq:12025550101"},
		{"empty-value", `"wa:" (an empty value)`, "wa:"},
		{"space", "with a space in its value", "wa:1202555 0101@s.whatsapp.net"},
		{"value-257", "with a value of 257 bytes", "wa:" + strings.Repeat("1", 257)},
		{"non-ascii", "with a non-ASCII character (U+00E9) in its value", "wa:12025550101@s.whatsapp.nét"},
		{"no-colon", `"wa12025550101@s.whatsapp.net" (no colon)`, "wa12025550101@s.whatsapp.net"},
	}
}

// withEnv returns s with the request envelope env.
func (s rqSpec) withEnv(env canonical.Value) rqSpec {
	s.env = env
	return s
}

// sigSL returns env with the S half of its signature value replaced by L
// (RFC-0006 §6.4 step 2).
func sigSL(env canonical.Value) canonical.Value {
	raw, _ := identity.DecodeB64URL(sigValue(env))
	return set(env, "signature.value", S(identity.EncodeB64URL(append(append([]byte{}, raw[:32]...), le32(edL)...))))
}

// signWithTag returns an envelope of p signed by the named identity under
// tag (a wrong tag, for the E_SIGNATURE vectors).
func (g *gen) signWithTag(tag string, p canonical.Value, signer string) canonical.Value {
	v := identity.EncodeB64URL(ed25519.Sign(g.actors[signer].sk, agreement.SigningInput(tag, p)))
	return agreement.Envelope(p, agreement.AlgEd25519, g.did(signer), v)
}

// ----------------------------------------------------------------------
// Bundle (QB1, QB2)
// ----------------------------------------------------------------------

func (r *reqBuilder) bundleRules() {
	g := r.g
	inv := func(ids ...string) []string { return ids }
	r.add("bundle-spec-0-9", "indeterminate",
		`RFC-0007 QB1, §9.2: a bundle declaring "warded/0.9" with arbitrary content halts with E_UNSUPPORTED_SPEC: every field null except key_revocation unsupported.`,
		inv(), []byte("{\n  \"spec\": \"warded/0.9\",\n  \"type\": \"warded.request-bundle\",\n  \"request\": [1, 2, 3],\n  \"future\": {\"a\": null}\n}\n"), expReqHalt())
	r.add("bundle-spec-0-6", "indeterminate",
		`RFC-0007 QB1: the baseline bundle with bundle spec "warded/0.6" (an earlier version) halts with E_UNSUPPORTED_SPEC.`,
		inv(), pretty(set(r.base.value(), "spec", S("warded/0.6"))), expReqHalt())
	r.add("bundle-spec-not-string", "invalid", "RFC-0007 QB1: the bundle spec is the number 7 (E_SCHEMA).",
		inv(), pretty(set(r.base.value(), "spec", canonical.Int(7))), expReqInvalid("E_SCHEMA"))
	r.add("bundle-top-level-array", "invalid", "RFC-0007 QB1: the input is an array holding the baseline bundle (E_SCHEMA).",
		inv(), pretty(canonical.Array(r.base.value())), expReqInvalid("E_SCHEMA"))
	qb2 := func(name, what string, b canonical.Value) {
		r.add(name, "invalid", "RFC-0007 QB2, §5.1: "+what+" (E_SCHEMA).", inv(), pretty(b), expReqInvalid("E_SCHEMA"))
	}
	bv := r.base.value()
	qb2("bundle-type-wrong", `the bundle type is "warded.bundle"`, set(bv, "type", S(agreement.TypeBundle)))
	qb2("bundle-type-missing", "the bundle has no type member (required)", del(bv, "type"))
	qb2("bundle-unknown-member", "the bundle has an extra member extra", set(bv, "extra", canonical.Array()))
	qb2("bundle-request-missing", "the bundle has no request member", del(bv, "request"))
	qb2("bundle-request-array", `request is an array holding the request envelope, not an object; the bundle spec is "warded/0.8", so QB1 passes and QB2 rejects it`,
		set(bv, "request", canonical.Array(r.base.env)))
	qb2("bundle-delegations-missing", "the bundle has no delegations member (required, even when empty)", del(bv, "delegations"))
	nine := make([]canonical.Value, 9)
	for i := range nine {
		nine[i] = r.sh.res.env
	}
	qb2("bundle-delegations-9", "delegations has 9 elements (a chain has at most 8 links)", set(bv, "delegations", canonical.Array(nine...)))
	qb2("bundle-delegations-object", "delegations is an object holding the delegation, not an array",
		set(bv, "delegations", canonical.Object(canonical.M("0", r.sh.res.env))))
	qb2("bundle-delegations-null", "delegations is null", set(bv, "delegations", canonical.Null()))
	sts := make([]canonical.Value, 33)
	for i := range sts {
		sts[i] = r.sh.resSt
	}
	qb2("bundle-revocations-33", "revocations has 33 elements", set(bv, "revocations", canonical.Array(sts...)))
	qb2("bundle-revocations-object", "revocations is an object holding alice's status, not an array",
		set(bv, "revocations", canonical.Object(canonical.M("0", r.sh.resSt))))
	long := g.longChain(256)
	qb2("bundle-key-events-257", "key_events has 257 elements (alice-w's inception and 256 rotations)", set(bv, "key_events", canonical.Array(kenvs(long...)...)))
	qb2("bundle-key-events-null", "key_events is null (an optional member that is present is an array; null is not absent)",
		set(bv, "key_events", canonical.Null()))
	qb2("bundle-args-array", "args is an array", set(bv, "args", canonical.Array(S(rqSalt), S("Hello Bob"))))
	qb2("bundle-agreement-string", "agreement is a string (a version_id), not an object", set(bv, "agreement", S(fillerID("agreement string"))))
	s := r.base
	s.dels = nil
	r.add("bundle-delegations-empty", "indeterminate",
		"RFC-0007 §5.1, C10, §9.2: delegations is [] (the baseline status kept). C10 notes E_AUTHORITY_MISSING: the chain is not resolved. INDETERMINATE E_AUTHORITY_MISSING with request_id, agent, server, action, resource, args, identities [] and key_basis [] set, and owner, resources, authority, delegation_revocation and agreement null.",
		inv(), s.bytes(), reqOf(r.p, argsVerified).indet("E_AUTHORITY_MISSING"))
}

// ----------------------------------------------------------------------
// Kinds, chain and scope (C10–C12, QS)
// ----------------------------------------------------------------------

func (r *reqBuilder) chainRules() {
	g := r.g
	inv := func(ids ...string) []string { return ids }

	absent := r.leafReq(fillerID("absent leaf"))
	r.add("chain-leaf-absent", "indeterminate",
		"RFC-0007 C10: the request's authority names a delegation absent from the bundle (which holds the baseline delegation). INDETERMINATE E_AUTHORITY_MISSING; owner and resources null.",
		inv(), r.with(absent).bytes(), reqOf(absent.Value(), argsVerified).indet("E_AUTHORITY_MISSING"))
	ls, sts := r.chain2("parent absent", nil, nil)
	pq := r.leafReq(ls[1].id)
	s := r.with(pq)
	s.dels, s.stats = vals(ls[1].env), sts
	r.add("chain-parent-absent", "indeterminate",
		"RFC-0007 C10: the request names the leaf of a two-link chain whose root is absent from the bundle (both statuses present). INDETERMINATE E_AUTHORITY_MISSING; owner and resources null.",
		inv(), s.bytes(), reqOf(pq.Value(), argsVerified).indet("E_AUTHORITY_MISSING"))

	l8, st8 := r.chainN(8, "eight", nil)
	q8 := r.leafReq(l8[7].id)
	s = r.with(q8)
	s.dels, s.stats = envs(l8), st8
	exp8 := reqOf(q8.Value(), argsVerified).owned(r.alice, resR1, resR2).counted("fresh", ids(l8), times(rqNB, rqNB, rqNB, rqNB, rqNB, rqNB, rqNB, rqNB))
	r.add("chain-8-links", "valid",
		"RFC-0007 C10, RFC-0003 §2: a chain of 8 resource links from alice, audiences alternating agent-b and agent-a (the leaf's is agent-a), delegate 7 down to 0, all present, each listed as active by a status of its issuer (alice, agent-b, agent-a). VALID; authority.chain the 8 ids from root to leaf.",
		inv(), s.bytes(), exp8)
	r.keep("chain-8-links", s, exp8)
	l9, _ := r.chainN(9, "nine", nil)
	q9 := r.leafReq(l9[8].id)
	s = r.with(q9)
	s.dels, s.stats = envs(l9[1:]), nil
	r.add("chain-8-links-parent", "adversarial",
		"RFC-0007 C10, RFC-0003 C10 step 5: links 2 to 9 of a chain of 9 links (the root, link 1, absent: delegations holds at most 8). C10 reaches the eighth link, which still has a parent, and fails without looking that parent up: E_AUTHORITY_CHAIN, not E_AUTHORITY_MISSING.",
		inv(), s.bytes(), expReqInvalid("E_AUTHORITY_CHAIN"))

	conLeaf := g.link(func() authority.Delegation {
		d := g.cdel("alice", "agent-a", "consent leaf")
		d.Actions = []string{actSend}
		return d
	}())
	cq := r.leafReq(conLeaf.id)
	s = r.with(cq)
	s.dels, s.stats = vals(conLeaf.env), vals(g.status("alice", rqNB, []string{conLeaf.id}, nil))
	r.add("scope-consent-leaf", "adversarial",
		"RFC-0007 QS, RFC-0003 §7.8: the leaf is a consent delegation from alice to agent-a (roles [resource-owner], counterparties [bob], actions [msg.send], which D1 allows on a consent delegation), listed as active. A consent delegation never authorizes a request: E_SCOPE.",
		inv("NEG-005"), s.bytes(), expReqInvalid("E_SCOPE"))

	mixed := func(name, desc string, rootRes bool) {
		var root, leaf authority.Delegation
		if rootRes {
			root = g.rdel("alice", "agent-b", name+" root")
			leaf = g.cdel("agent-b", "agent-a", name+" leaf")
			leaf.Actions = []string{actSend}
		} else {
			root = g.cdel("alice", "agent-b", name+" root")
			root.Actions = []string{actRead, actSend}
			leaf = g.rdel("agent-b", "agent-a", name+" leaf")
		}
		root.Delegate = 1
		ls := g.chain(root, leaf)
		q := r.leafReq(ls[1].id)
		s := r.with(q)
		s.dels = envs(ls)
		s.stats = vals(g.status("alice", rqNB, []string{ls[0].id}, nil), g.status("agent-b", rqNB, []string{ls[1].id}, nil))
		r.add(name, "adversarial", desc, inv("NEG-005"), s.bytes(), expReqInvalid("E_AMPLIFICATION"))
	}
	mixed("amp-resource-root-consent-child", "RFC-0007 C12, RFC-0003 §7.8: a resource root (alice -> agent-b, delegate 1) with a consent child (agent-b -> agent-a, roles [resource-owner], actions [msg.send]) used as the request's chain. The kind of a chain is fixed by its root: E_AMPLIFICATION.", true)
	mixed("amp-consent-root-resource-child", "RFC-0007 C12, RFC-0003 §7.8: a consent root (alice -> agent-b, delegate 1, roles [resource-owner], counterparties [bob], actions [msg.read, msg.send]) with a resource child (agent-b -> agent-a, the baseline caveats) used as the request's chain. A child cannot change the kind: E_AMPLIFICATION.", false)

	vid := agreement.VersionID(g.rqAgr("V", "alice", "bob", "", "").Value())
	bindR := func(d *authority.Delegation) { d.Agreements, d.Counterparties = []string{vid}, []string{r.bob} }
	amp := func(name, what string, modR, modL func(*authority.Delegation), bound bool) {
		ls, sts := r.chain2(name, modR, modL)
		q := r.leafReq(ls[1].id)
		if bound {
			q.Agreement = vid
		}
		s := r.with(q)
		s.dels, s.stats = envs(ls), sts
		r.add(name, "adversarial", "RFC-0007 C12, RFC-0003 §10.2: in the two-link chain of valid-two-link, "+what+"; E_AMPLIFICATION.",
			inv("NEG-005"), s.bytes(), expReqInvalid("E_AMPLIFICATION"))
	}
	amp("amp-servers-not-subset", "the root grants servers [server-g] and the leaf servers [server-g, server-h]",
		func(d *authority.Delegation) { d.Servers = []string{r.serverG} }, func(d *authority.Delegation) { d.Servers = []string{r.serverG, r.serverH} }, false)
	amp("amp-resources-not-subset", "the root grants resources [R1, R2] and the leaf resources [R1, R3]",
		func(d *authority.Delegation) { d.Resources = []string{resR1, resR2} }, func(d *authority.Delegation) { d.Resources = []string{resR1, resR3} }, false)
	amp("amp-actions-not-subset", "the leaf grants actions [msg.send, msg.delete], the root [msg.read, msg.send]",
		nil, func(d *authority.Delegation) { d.Actions = []string{actSend, actDelete} }, false)
	amp("amp-agreements-dropped", "the root is bound (agreements [V], counterparties [bob]) and the leaf has neither agreements nor counterparties",
		bindR, nil, false)
	amp("amp-counterparties-not-subset", "the root is bound (agreements [V], counterparties [bob]) and the leaf has agreements [V] and counterparties [charlie]",
		bindR, func(d *authority.Delegation) {
			d.Agreements, d.Counterparties = []string{vid}, []string{g.did("charlie")}
		}, true)
	amp("amp-delegate-not-smaller", "the root has delegate 1 and the leaf delegate 1",
		nil, func(d *authority.Delegation) { d.Delegate = 1 }, false)
	amp("amp-window-later", "the leaf's not_after (10:00:01Z) is later than the root's (10:00:00Z)",
		nil, func(d *authority.Delegation) { d.NotAfter = "2026-12-10T10:00:01Z" }, false)

	r.add("shape-request-by-agent-b", "adversarial",
		"RFC-0007 C11: the request is issued and signed by agent-b, which is not the leaf's audience (agent-a); E_AUTHORITY_CHAIN.",
		inv("NEG-003"), r.base.withEnv(g.signReq(r.req(func(q *request.Request) { q.Issuer = r.agentB }).Value(), "agent-b")).bytes(),
		expReqInvalid("E_AUTHORITY_CHAIN"))
	{
		root := g.rdel("alice", "agent-b", "shape root")
		root.Delegate = 1
		rl := g.link(root)
		leaf := g.rdel("agent-c", "agent-a", "shape leaf")
		leaf.Parent = rl.id
		ll := g.link(leaf)
		q := r.leafReq(ll.id)
		s := r.with(q)
		s.dels = vals(rl.env, ll.env)
		s.stats = vals(g.status("alice", rqNB, []string{rl.id}, nil), g.status("agent-c", rqNB, []string{ll.id}, nil))
		r.add("shape-link-issuer-not-parent-audience", "adversarial",
			"RFC-0007 C11: a two-link chain whose root is alice -> agent-b and whose leaf, naming the root as parent, is issued by agent-c; E_AUTHORITY_CHAIN.",
			inv("NEG-003"), s.bytes(), expReqInvalid("E_AUTHORITY_CHAIN"))
	}

	malL, malSt := r.one("mallory", "mallory root", nil)
	mq := r.leafReq(malL.id)
	s = r.with(mq)
	s.dels, s.stats = vals(malL.env), vals(malSt)
	r.add("owner-mallory", "adversarial",
		"RFC-0007 C11, §9.1, §11.2, §11.9: a root issued by mallory to agent-a with the baseline caveats, listed as active by mallory. VALID with owner mallory: VerifyRequest names the owner, and the server, or any other relying party, refuses an owner it does not recognize. The refusal is outside VerifyRequest; the --owner option of warded-verify verify-request, pinned to alice, reports the mismatch on this bundle.",
		inv("NEG-003"), s.bytes(), reqOf(mq.Value(), argsVerified).owned(g.did("mallory"), resR1, resR2).counted("fresh", []string{malL.id}, times(rqNB)))

	r13L, r13St := r.one("alice", "R1 R3", func(d *authority.Delegation) { d.Resources = []string{resR1, resR3} })
	r13Q := r.req(func(q *request.Request) { q.Authority = r13L.id; q.Resource = resR3 })
	s = r.with(r13Q)
	s.dels, s.stats = vals(r13L.env), vals(r13St)
	r.add("valid-each-action-each-resource", "valid",
		"RFC-0003 §7.8, RFC-0007 QS: a leaf with actions [msg.read, msg.send] and resources [R1, R3] and a request to send to R3. A delegation authorizes each of its actions on each of its resources. VALID; resources [R1, R3].",
		inv("NEG-005"), s.bytes(), reqOf(r13Q.Value(), argsVerified).owned(r.alice, resR1, resR3).counted("fresh", []string{r13L.id}, times(rqNB)))

	scope := func(name, what string, s rqSpec) {
		r.add(name, "adversarial", "RFC-0007 QS: "+what+"; E_SCOPE.", inv("NEG-005"), s.bytes(), expReqInvalid("E_SCOPE"))
	}
	scope("scope-server-h", "the request names server-h, which the leaf (servers [server-g]) does not list", r.with(r.req(func(q *request.Request) { q.Server = r.serverH })))
	scope("scope-action-delete", `the action "msg.delete", which the leaf does not grant`, r.with(r.req(func(q *request.Request) { q.Action = actDelete })))
	scope("scope-resource-r3", "the resource R3 (charlie's chat), which the leaf does not list", r.with(r.req(func(q *request.Request) { q.Resource = resR3 })))
	scope("scope-resource-case", `the resource "wa:12025550101@S.whatsapp.net" (R1 with one letter of its value in upper case: no case folding)`,
		r.with(r.req(func(q *request.Request) { q.Resource = "wa:12025550101@S.whatsapp.net" })))
	r1L, r1St := r.one("alice", "R1 only", func(d *authority.Delegation) { d.Resources = []string{resR1} })
	s = r.with(r.req(func(q *request.Request) { q.Authority = r1L.id; q.Resource = resR2 }))
	s.dels, s.stats = vals(r1L.env), vals(r1St)
	scope("scope-alias-r2", "R2 requested under a leaf that lists only R1 (two identifiers of one chat are distinct identifiers)", s)
	scope("scope-agreement-unbound-leaf", "the request names an agreement (V) under an unbound leaf (no embedded agreement)",
		r.with(r.req(func(q *request.Request) { q.Agreement = vid })))
	bL, bSt := r.one("alice", "bound scope", bindR)
	s = r.with(r.leafReq(bL.id))
	s.dels, s.stats = vals(bL.env), vals(bSt)
	scope("scope-no-agreement-bound-leaf", "the request names no agreement under a leaf bound to V (agreements [V], counterparties [bob])", s)
	vOther := agreement.VersionID(g.rqAgr("V other", "alice", "bob", "", "").Value())
	s = r.with(r.req(func(q *request.Request) { q.Authority = bL.id; q.Agreement = vOther }))
	s.dels, s.stats = vals(bL.env), vals(bSt)
	scope("scope-agreement-not-listed", "the request names the version V', which the bound leaf (agreements [V]) does not list", s)
}
