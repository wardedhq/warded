// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
)

// boundSnapshots appends the request vectors that separate the two
// key_snapshots lists of a bound request (RFC-0007 §9.2): that of the result,
// for the run of the request bundle, and that of its agreement summary, for
// the embedded run. Both runs are given the same key history, so only which
// identities each one judges tells the lists apart. Every request is VALID
// and no bundle holds a key event. Each list is written by hand from
// RFC-0002 §7.5 and RFC-0007 §9.2.
func (r *reqBuilder) boundSnapshots() {
	g := r.g
	aInc, bInc := g.incs["alice-w"], g.incs["bob-w"]
	aR := g.report(aInc, -1)
	sAlice, sBob := snapshotOf(aInc), snapshotOf(bInc)
	// The two key snapshots, the greater snapshot_id first.
	pair := []canonical.Value{sAlice, sBob}
	if keylog.SnapshotID(sAlice) < keylog.SnapshotID(sBob) {
		pair = []canonical.Value{sBob, sAlice}
	}
	// add appends a request under a root of owner that names, and is bound
	// to, a version between owner and counterparty. With aliceStatus, the
	// request bundle also holds a status by alice-w that lists nothing: S8
	// judges its key. top and inner are the two lists, by key snapshot.
	add := func(name, desc, owner, counterparty string, aliceStatus bool, supplied []canonical.Value, kr string, ids []idReport, top, inner []canonical.Value) {
		label := name + " " + owner + " " + counterparty
		v := g.rqAgr(label, owner, counterparty, "", "").Value()
		vid := agreement.VersionID(v)
		d := g.rdel(owner, "agent-a", label)
		d.Agreements, d.Counterparties = []string{vid}, []string{g.did(counterparty)}
		l := g.link(d)
		q := r.req(func(q *request.Request) { q.Authority = l.id; q.Agreement = vid })
		s := r.with(q)
		s.dels, s.stats = []canonical.Value{l.env}, []canonical.Value{g.status(owner, rqNB, []string{l.id}, nil)}
		if aliceStatus {
			s.stats = append(s.stats, g.status("alice-w", rqNB, nil, nil))
		}
		s.agr = vp(g.fullBundle(v))
		exp := reqOf(q.Value(), argsVerified).owned(g.did(owner), resR1, resR2).counted("fresh", []string{l.id}, times(rqNB)).
			keys(kr, ids).snaps(top...).bound(summary("VALID", "", vid, "WITHIN_VALIDITY").snaps(inner...))
		r.vs = append(r.vs, reqVector{name: name, desc: desc, category: "valid", at: rqAt, bundle: s.bytes(), history: snaps(supplied...), exp: exp})
	}
	L := func(v ...canonical.Value) []canonical.Value { return v }

	add("kel-history-bound-snapshots-embedded-only",
		"RFC-0007 §9.2, RFC-0002 §7.5: alice, a did:key, owns the resource, and the request binds to a version between alice and bob-w, whose inception is known only from the supplied key snapshot. Only the embedded run judges bob-w: VALID; identities []; key_snapshots []; agreement.key_snapshots [the snapshot_id].",
		"alice", "bob-w", false, L(sBob), keyRevocation, nil, nil, L(sBob))
	add("kel-history-bound-snapshots-request-only",
		"RFC-0007 §9.2, RFC-0002 §7.5: the request binds to a version between alice and bob, both did:key, and the request bundle also holds a status by alice-w, whose inception is known only from the supplied key snapshot. S8 of the request's run judges alice-w; the embedded run judges no did:warded: VALID; key_revocation unsupported (the owner is a did:key); key_snapshots [the snapshot_id]; agreement.key_snapshots [].",
		"alice", "bob", true, L(sAlice), keyRevocation, []idReport{aR}, L(sAlice), nil)
	add("kel-history-bound-snapshots-each-own",
		"RFC-0007 §9.2, RFC-0002 §7.5: the version is between alice, a did:key, and bob-w, and the request bundle also holds a status by alice-w; the key snapshots of both inceptions are supplied. Each run judges one identity, and not the same one: VALID; key_snapshots [that of alice-w]; agreement.key_snapshots [that of bob-w].",
		"alice", "bob-w", true, pair, keyRevocation, []idReport{aR}, L(sAlice), L(sBob))
	add("kel-history-bound-snapshots-shared",
		"RFC-0007 §9.2, RFC-0002 §7.5: alice-w owns the resource and the version is between alice-w and bob-w; the key snapshots of both inceptions are supplied, the greater snapshot_id first. The request's run judges alice-w, the embedded run both: VALID; key_revocation unchecked; key_snapshots [that of alice-w]; agreement.key_snapshots lists both, in byte order.",
		"alice-w", "bob-w", false, pair, "unchecked", []idReport{aR}, L(sAlice), L(sAlice, sBob))
	add("kel-history-bound-snapshots-neither",
		"RFC-0007 §9.2, RFC-0002 §7.5: the request binds to a version between alice and bob, both did:key, and the key snapshot of bob-w is supplied. No run judges him: VALID; key_snapshots []; agreement.key_snapshots [], not null.",
		"alice", "bob", false, L(sBob), keyRevocation, nil, nil, nil)
}
