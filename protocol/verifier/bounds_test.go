// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"crypto/ed25519"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
)

// TestBounds derives the bounds of one run and of one call from the limits
// that the verifiers enforce, and checks that the RFCs state them: RFC-0002
// §6.4 and §10, RFC-0004 §13, RFC-0005 §17 and RFC-0007 §5.3. A change of a
// limit, or of a step that verifies a signature or computes a nextdigest,
// has to change these texts too.
func TestBounds(t *testing.T) {
	// rotations is the number of nextdigest computations at K9 for n
	// witnessed rotations of one chain, the first with anc ancestors: one per
	// signature (clause 2), one for self-commitment and one per ancestor
	// (clause 3), and one per witness key (clause 4). No other shape of n
	// rotations has more ancestors than a chain.
	rotations := func(n, anc int) int {
		sum := 0
		for i := 0; i < n; i++ {
			sum += keylog.MaxSignatures + 1 + anc + i + keylog.MaxWitnesses
		}
		return sum
	}
	const (
		signatures = keylog.MaxEvents * keylog.MaxSignatures
		// agr counts the signatures of an RFC-0004 run beside its consents,
		// delegations and statuses.
		agr = signatures + keylog.MaxCheckpoints
		// Presented with a supplied key history: the elements of the bundle
		// and those of the history, over the records of one key snapshot.
		presented = keylog.MaxEvents + keylog.MaxSuppliedEvents
		inception = 1 + keylog.MaxWitnesses // K7
	)
	bundle := inception + rotations(keylog.MaxEvents-1, 1)
	run := rotations(presented, keylog.MaxRecords)
	// The part of a run that the bundle causes: its rotations at the end of
	// the longest chain that the verifier can supply.
	share := rotations(keylog.MaxEvents, keylog.MaxRecords+keylog.MaxSuppliedEvents)
	h4, h6 := keylog.MaxSuppliedEvents*keylog.MaxSignatures, rotations(keylog.MaxSuppliedEvents, keylog.MaxRecords)

	// figure writes n as the RFCs do: groups of three digits from 10 000 on.
	figure := func(n int) string {
		s := strconv.Itoa(n)
		if len(s) < 5 {
			return s
		}
		for i := len(s) - 3; i > 0; i -= 3 {
			s = s[:i] + " " + s[i:]
		}
		return s
	}
	for _, c := range []struct {
		file    string
		figures []int
	}{
		{"RFC-0002-identity.md", []int{signatures, bundle, bundle - keylog.MaxEvents*keylog.MaxWitnesses, h4, h6, run, share}},
		{"RFC-0004-agreements.md", []int{signatures, agr, bundle, h4, h6, run, share}},
		{"RFC-0005-negotiation.md", []int{signatures, bundle, h4, h6, run, share}},
		{"RFC-0007-resource-requests.md", []int{signatures, 1 + request.MaxDelegations + request.MaxRevocations + agr +
			maxConsents + maxDelegations + maxRevocations + agr, 2 * bundle, h4, h6, 2 * run, 2 * share}},
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "spec", c.file))
		if err != nil {
			t.Fatal(err)
		}
		words := " " + strings.Join(strings.Fields(strings.ReplaceAll(string(raw), "*", " ")), " ")
		for _, n := range c.figures {
			if !strings.Contains(words, " "+figure(n)) && !strings.Contains(words, "("+figure(n)) {
				t.Errorf("%s does not state the bound %s", c.file, figure(n))
			}
		}
	}
	t.Logf("bundle %d, run %d, share %d, H4 %d, H6 %d", bundle, run, share, h4, h6)
}

// TestLongestHistory verifies a bundle whose participant has as many key
// events as one run can judge (RFC-0002 §9.7), in one chain: MaxRecords in a
// key snapshot, MaxSuppliedEvents in logs, and in the bundle MaxEvents, the
// last of which introduces the op key that signs the consent.
func TestLongestHistory(t *testing.T) {
	const (
		supplied = keylog.MaxRecords + keylog.MaxSuppliedEvents
		total    = supplied + keylog.MaxEvents
	)
	op := func(i int) ed25519.PrivateKey { return key("long op " + strconv.Itoa(i)) }
	rot := key("long rot")
	var (
		envs    []canonical.Value
		x, prev string
	)
	for i := 0; i < total; i++ {
		e := keylog.Event{Kind: keylog.KindRotation, Identity: x, Sequence: int64(i), Prev: prev,
			Nonce: binary.BigEndian.AppendUint64(make([]byte, 8), uint64(i)), Key: didOf(op(i))}
		signers := []ed25519.PrivateKey{op(i), rot}
		if i == 0 {
			e.Kind, signers = keylog.KindInception, signers[:1]
		}
		e.Next = keylog.Commit(e.Nonce, 1, didOf(rot))
		p := e.Value()
		if i == 0 {
			x = keylog.Identity(p)
		}
		envs, prev = append(envs, keylog.Sign(p, signers...)), keylog.EventID(p)
	}
	// Each log has MaxEvents elements, as many as a log can have.
	log := func(from int) []byte { return canonical.Encode(keylog.Log(envs[from : from+keylog.MaxEvents]...)) }
	var snapshot []byte
	for i := 0; i < keylog.MaxRecords; i += keylog.MaxEvents {
		r, err := keylog.SnapshotKeyEvents(log(i), x, "", snapshot)
		if err != nil || r.Error != nil {
			t.Fatalf("snapshot up to %d: %+v, %v", i+keylog.MaxEvents, r, err)
		}
		snapshot = r.Snapshot
	}
	h := keylog.History{Snapshots: [][]byte{snapshot}}
	for i := keylog.MaxRecords; i < supplied; i += keylog.MaxEvents {
		h.Logs = append(h.Logs, log(i))
	}
	bob := didOf(key("bob"))
	agr := agreement.Agreement{Version: 1, Nonce: make([]byte, 16), CreatedAt: "2026-12-08T10:00:00Z", Title: "t", ConsentRule: agreement.RuleUnanimous,
		Participants: []agreement.Participant{{Actor: x, Role: "member"}, {Actor: bob, Role: "member"}}}.Value()
	consent := func(actor string, sk ed25519.PrivateKey) canonical.Value {
		return agreement.Sign(agreement.NewConsent(agr, actor, "member", "2026-12-08T10:05:00Z").Value(), sk)
	}
	bundle := canonical.Encode(agreement.WithKeyEvents(agreement.Bundle(agr, consent(x, op(total-1)), consent(bob, key("bob"))), envs[supplied:]))
	r, err := VerifyWithHistory(bundle, at, h)
	if err != nil || r.Verdict != Valid || len(r.Identities) != 1 || r.Identities[0].Sequence == nil || *r.Identities[0].Sequence != total-1 ||
		len(r.KeySnapshots) != 1 {
		t.Fatalf("%d key events: %+v, %v", total, r, err)
	}
}
