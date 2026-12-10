// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package request_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"
)

const (
	agent  = "did:key:z6MkeiBDeo3KRL84h69esRpTYb5jZ8BGC47Yg8BMRwpoNLho"
	server = "did:key:z6Mkgqkihigo2vWRRhsikHiyWwwSGdZfKfNNuNy87qB99tWS"
)

// args is an arguments object: not a protocol object, so a null member is
// accepted and hashed like any other (RFC-0007 §3).
func args() canonical.Value {
	return canonical.Object(
		canonical.M("text", canonical.String("Hello Bob")),
		canonical.M("salt", canonical.String("AAECAwQFBgcICQoLDA0ODw")),
		canonical.M("n", canonical.Null()),
	)
}

func nonce() []byte {
	n := make([]byte, 16)
	for i := range n {
		n[i] = byte(i)
	}
	return n
}

func baseline() request.Request {
	return request.Request{
		Issuer:    agent,
		Server:    server,
		Action:    "msg.send",
		Resource:  "wa:12025550101@s.whatsapp.net",
		Args:      request.ArgsDigest(args()),
		Authority: "sha256:" + strings.Repeat("ab", 32),
		Nonce:     nonce(),
		IssuedAt:  "2026-12-10T09:02:00Z",
		ExpiresAt: "2026-12-10T09:07:00Z",
	}
}

// TestKnownAnswers pins request_id and the arguments digest (RFC-0007 §6)
// to values computed by an independent implementation of
// hashref(tag, JCS(value)).
func TestKnownAnswers(t *testing.T) {
	if got, want := request.ArgsDigest(args()), "sha256:3635c4ebb090126d6d7f1d78cf5ea19fe3a6219251ebb4300bd6481ba4115dca"; got != want {
		t.Errorf("ArgsDigest = %s, want %s", got, want)
	}
	if got, want := request.RequestID(baseline().Value()), "sha256:01647254f86cc000b7af47a6eaa7601516d112a59e20badaba96eec7d4eb6b58"; got != want {
		t.Errorf("RequestID = %s, want %s", got, want)
	}
	// Without resource and args, with agreement.
	q := baseline()
	q.Resource, q.Args, q.Agreement = "", "", "sha256:"+strings.Repeat("cd", 32)
	if got, want := request.RequestID(q.Value()), "sha256:8c75be53eba8bf78ef5484354a33eabcbfd8950629f4c6cbbb59c87aa88b0c8c"; got != want {
		t.Errorf("RequestID (bound, no resource) = %s, want %s", got, want)
	}
	// hashref(tag, v) = "sha256:" || hex(SHA-256(tag || 0x00 || JCS(v))).
	sum := sha256.Sum256(append([]byte(request.TagRequestArgs+"\x00"), canonical.Encode(args())...))
	if request.ArgsDigest(args()) != canonical.HashRef(request.TagRequestArgs, args()) ||
		request.ArgsDigest(args()) != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Error("ArgsDigest is not hashref(warded/v1/request-args, object)")
	}
}

func TestValueMembers(t *testing.T) {
	names := func(v canonical.Value) string {
		var out []string
		for _, m := range v.Members {
			out = append(out, m.Name)
		}
		return strings.Join(out, ",")
	}
	if got := names(baseline().Value()); got != "type,spec,issuer,server,action,resource,args,authority,nonce,issued_at,expires_at" {
		t.Errorf("members %s", got)
	}
	q := baseline()
	q.Resource, q.Args, q.Agreement = "", "", "sha256:"+strings.Repeat("cd", 32)
	if got := names(q.Value()); got != "type,spec,issuer,server,action,authority,agreement,nonce,issued_at,expires_at" {
		t.Errorf("members %s", got)
	}
	if s, _ := q.Value().Get("spec"); s.Str != "warded/0.7" {
		t.Errorf("spec %q", s.Str)
	}
	if n, _ := q.Value().Get("nonce"); n.Str != "AAECAwQFBgcICQoLDA0ODw" {
		t.Errorf("nonce %q", n.Str)
	}
}

// TestRequestIDCommits checks that request_id commits to every member of
// the payload and to nothing else: the signature is not part of it.
func TestRequestIDCommits(t *testing.T) {
	base := request.RequestID(baseline().Value())
	for name, mod := range map[string]func(*request.Request){
		"server":     func(q *request.Request) { q.Server = agent },
		"action":     func(q *request.Request) { q.Action = "msg.read" },
		"resource":   func(q *request.Request) { q.Resource = "" },
		"args":       func(q *request.Request) { q.Args = "" },
		"authority":  func(q *request.Request) { q.Authority = "sha256:" + strings.Repeat("ac", 32) },
		"agreement":  func(q *request.Request) { q.Agreement = "sha256:" + strings.Repeat("cd", 32) },
		"nonce":      func(q *request.Request) { q.Nonce = append(nonce(), 0) },
		"issued_at":  func(q *request.Request) { q.IssuedAt = "2026-12-10T09:02:01Z" },
		"expires_at": func(q *request.Request) { q.ExpiresAt = "2026-12-10T09:06:59Z" },
	} {
		q := baseline()
		mod(&q)
		if request.RequestID(q.Value()) == base {
			t.Errorf("%s: request_id unchanged", name)
		}
	}
	seed := sha256.Sum256([]byte("request test key"))
	sk := ed25519.NewKeyFromSeed(seed[:])
	q := baseline()
	q.Issuer = identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey))
	env := request.SignRequest(q.Value(), sk)
	other := env.Clone()
	other.Set("signature", canonical.Object(canonical.M("alg", canonical.String("X"))))
	p1, _ := env.Get("payload")
	p2, _ := other.Get("payload")
	if request.RequestID(p1) != request.RequestID(p2) || request.RequestID(p1) != request.RequestID(q.Value()) {
		t.Error("request_id depends on the signature")
	}
}

// TestArgsDigestCanonical checks that the digest is over the canonical
// form: member order and whitespace do not change it, any value does.
func TestArgsDigestCanonical(t *testing.T) {
	a, err := canonical.Parse([]byte(`{ "n": null, "salt": "AAECAwQFBgcICQoLDA0ODw", "text": "Hello Bob" }`))
	if err != nil {
		t.Fatal(err)
	}
	if request.ArgsDigest(a) != request.ArgsDigest(args()) {
		t.Error("digest depends on member order")
	}
	b, _ := canonical.Parse([]byte(`{"n":null,"salt":"AAECAwQFBgcICQoLDA0ODw","text":"Hello Bop"}`))
	if request.ArgsDigest(b) == request.ArgsDigest(args()) {
		t.Error("digest ignores a value")
	}
	if request.ArgsDigest(canonical.Object()) != canonical.HashRef(request.TagRequestArgs, canonical.Object()) {
		t.Error("empty object")
	}
	// The tags are distinct: an object hashed as a request is not its
	// arguments digest.
	if request.RequestID(args()) == request.ArgsDigest(args()) {
		t.Error("request-id and request-args tags collide")
	}
}

// TestSignRequest checks the signature of RFC-0007 §4.2: Ed25519 by the
// agent over M("warded/v1/request", payload), signature.key the agent.
func TestSignRequest(t *testing.T) {
	seed := sha256.Sum256([]byte("request test key"))
	sk := ed25519.NewKeyFromSeed(seed[:])
	pub := sk.Public().(ed25519.PublicKey)
	q := baseline()
	q.Issuer = identity.EncodeDIDKey(pub)
	env := request.SignRequest(q.Value(), sk)
	sig, _ := env.Get("signature")
	alg, _ := sig.Get("alg")
	key, _ := sig.Get("key")
	val, _ := sig.Get("value")
	if alg.Str != "Ed25519" || key.Str != q.Issuer {
		t.Fatalf("signature %s %s", alg.Str, key.Str)
	}
	raw, ok := identity.DecodeB64URL(val.Str)
	if !ok || len(val.Str) != 86 {
		t.Fatalf("value %q", val.Str)
	}
	if !ed25519.Verify(pub, agreement.SigningInput(request.TagRequest, q.Value()), raw) {
		t.Error("signature does not verify over M(warded/v1/request, payload)")
	}
	for _, tag := range []string{agreement.TagConsent, "warded/v1/delegation"} {
		if ed25519.Verify(pub, agreement.SigningInput(tag, q.Value()), raw) {
			t.Errorf("signature verifies under %s", tag)
		}
	}
}

func TestBundleValue(t *testing.T) {
	names := func(v canonical.Value) string {
		var out []string
		for _, m := range v.Members {
			out = append(out, m.Name)
		}
		return strings.Join(out, ",")
	}
	env := canonical.Object(canonical.M("payload", baseline().Value()))
	b := request.Bundle{Request: env}
	if got := names(b.Value()); got != "type,spec,request,delegations" {
		t.Errorf("minimal bundle members %s", got)
	}
	if d, _ := b.Value().Get("delegations"); d.Kind != canonical.KindArray || len(d.Elems) != 0 {
		t.Error("delegations not written as []")
	}
	a, agr := args(), canonical.Object()
	b = request.Bundle{Request: env, Args: &a, Delegations: []canonical.Value{canonical.Object()},
		Revocations: []canonical.Value{}, KeyEvents: []canonical.Value{}, Agreement: &agr}
	if got := names(b.Value()); got != "type,spec,request,args,delegations,revocations,key_events,agreement" {
		t.Errorf("full bundle members %s", got)
	}
	if ty, _ := b.Value().Get("type"); ty.Str != request.TypeBundle {
		t.Errorf("type %s", ty.Str)
	}
}

// TestRoundTrip builds a request bundle with this package and the
// authority package and checks that VerifyRequest accepts it.
func TestRoundTrip(t *testing.T) {
	key := func(name string) ed25519.PrivateKey {
		seed := sha256.Sum256([]byte("warded test vector key: " + name))
		return ed25519.NewKeyFromSeed(seed[:])
	}
	did := func(sk ed25519.PrivateKey) string { return identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey)) }
	alice, agentA, serverG := key("alice"), key("agent-a"), key("server-g")
	b, at := roundTripBundle(did(alice), did(agentA), did(serverG), alice, agentA)
	res, err := verifier.VerifyRequest(canonical.Encode(b), at)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verifier.Valid || *res.Owner != did(alice) || *res.Agent != did(agentA) || *res.Args != verifier.ArgsVerified {
		t.Fatalf("result %+v", res)
	}
}

// roundTripBundle returns a request bundle with the README M5 baseline:
// a resource root from owner to agent (actions [msg.read, msg.send],
// servers [server], resources [R1, R2], one hour from 09:00:00Z, fresh),
// and a request to send to R1 with its arguments object disclosed; and
// the verification time.
func roundTripBundle(owner, agentID, serverID string, ownerSK, agentSK ed25519.PrivateKey) (canonical.Value, string) {
	d := authority.Delegation{
		Issuer: owner, Audience: agentID, Nonce: nonce(),
		Actions: []string{"msg.read", "msg.send"}, Servers: []string{serverID},
		Resources: []string{"wa:12025550101@s.whatsapp.net", "wa:184467440737095@lid"},
		NotBefore: "2026-12-10T09:00:00Z", NotAfter: "2026-12-10T10:00:00Z",
		Check: authority.CheckStatus, MaxAge: 3600,
	}
	dp := d.Value()
	id := authority.DelegationID(dp)
	st := authority.SignStatus(authority.Status{Issuer: owner, IssuedAt: "2026-12-10T09:00:00Z", Active: []string{id}}.Value(), ownerSK)
	q := baseline()
	q.Issuer, q.Server, q.Authority = agentID, serverID, id
	a := args()
	return request.Bundle{
		Request:     request.SignRequest(q.Value(), agentSK),
		Args:        &a,
		Delegations: []canonical.Value{authority.SignDelegation(dp, ownerSK)},
		Revocations: []canonical.Value{st},
	}.Value(), "2026-12-10T09:03:00Z"
}
