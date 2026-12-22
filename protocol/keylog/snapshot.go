// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"errors"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Record is one record of a key snapshot (RFC-0002 §5.12): the event_id of
// one event of the identity's chain and the members of its payload that
// later key events are checked against. Nonce is the member as written
// (b64url). Key is "" and Next nil for a terminal rotation; Compromised and
// Witnesses are nil when the event has no such member.
type Record struct {
	Event       string
	Nonce       string
	Key         string
	Next        *Next
	Compromised []string
	Witnesses   *Witnesses
}

// Value returns the record. Value writes what it is given; it validates
// nothing.
func (r Record) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	v := canonical.Object(M("event", S(r.Event)), M("nonce", S(r.Nonce)))
	if r.Key != "" {
		v.Set("key", S(r.Key))
	}
	if r.Next != nil {
		v.Set("next", r.Next.Value())
	}
	if r.Compromised != nil {
		v.Set("compromised", strArray(r.Compromised))
	}
	if r.Witnesses != nil {
		v.Set("witnesses", r.Witnesses.Value())
	}
	return v
}

// Snapshot is a key snapshot (RFC-0002 §5.12): the records of an
// identity's chain from its inception to an anchor, records[i] for the
// event at sequence i. It is unsigned, a trust input of the verifier that
// holds it. Make one with SnapshotKeyEvents, not by hand.
type Snapshot struct {
	Identity string
	Records  []Record
}

// Value returns the key snapshot object. It carries no spec member (§5.8).
func (s Snapshot) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	records := make([]canonical.Value, len(s.Records))
	for i, r := range s.Records {
		records[i] = r.Value()
	}
	return canonical.Object(M("type", S(TypeSnapshot)), M("identity", S(s.Identity)), M("records", canonical.Array(records...)))
}

// SnapshotID returns snapshot_id = hashref("warded/v1/key-snapshot-id",
// snapshot) (RFC-0002 §5.12).
func SnapshotID(snapshot canonical.Value) string {
	return canonical.HashRef(TagSnapshotID, snapshot)
}

// snapshot is a key snapshot that passed CheckKeySnapshot, with the event
// that each record describes: records[i] has sequence i, is the inception
// of the identity for i = 0 and otherwise a rotation of the identity whose
// prev is the event of records[i-1].
type snapshot struct {
	identity string
	id       string // snapshot_id
	records  []*event
}

// SnapshotCheck is the result of CheckKeySnapshot (RFC-0002 §8.1).
// SnapshotID is nil (null) when the verdict is INVALID.
type SnapshotCheck struct {
	Verdict    string  `json:"verdict"`
	Error      *string `json:"error"`
	SnapshotID *string `json:"snapshot_id"`
}

// CheckKeySnapshot checks the raw bytes of a key snapshot (RFC-0002 §8.1):
// P1, then S1–S4. It says that the snapshot is well formed, not that it is
// true: a snapshot is audited by making it again from the key event logs
// (SnapshotKeyEvents).
func CheckKeySnapshot(data []byte) SnapshotCheck {
	s, code := readSnapshot(data)
	if code != "" {
		return SnapshotCheck{Verdict: Invalid, Error: &code}
	}
	return SnapshotCheck{Verdict: Valid, SnapshotID: &s.id}
}

// readSnapshot is CheckKeySnapshot; it returns the snapshot, or the code
// of the first failing step.
func readSnapshot(data []byte) (*snapshot, string) {
	// P1. warded-json-v1 checks (RFC-0006 §2.1).
	v, err := canonical.Parse(data)
	if err != nil {
		return nil, parseCode(err)
	}
	// S1. Schema.
	s, ok := parseSnapshot(v)
	if !ok {
		return nil, ESchema
	}
	// S2. Rules 5–6 for the keys of each record.
	for _, r := range s.records {
		if !keysValid(r) {
			return nil, EKey
		}
	}
	// S3. The first record is the inception that the identity names.
	if s.records[0].id != "sha256:"+s.identity[len(identity.DIDWardedPrefix):] {
		return nil, EKeySnapshot
	}
	// S4. One record per event.
	seen := map[string]bool{}
	for _, r := range s.records {
		if seen[r.id] {
			return nil, EKeySnapshot
		}
		seen[r.id] = true
	}
	s.id = SnapshotID(v)
	return s, ""
}

// parseCode is the code of a P1 failure (RFC-0006 §2.1).
func parseCode(err error) string {
	var ce *canonical.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return canonical.EJSON
}

// SnapshotResult is the result of SnapshotKeyEvents (RFC-0002 §8.2).
// SnapshotID and Sequence are nil (null) when Error is set. Snapshot is the
// warded-jcs-v1 form of the snapshot, nil when Error is set; it is not a
// member of the result object.
type SnapshotResult struct {
	Error      *string `json:"error"`
	SnapshotID *string `json:"snapshot_id"`
	Sequence   *int64  `json:"sequence"`
	Snapshot   []byte  `json:"-"`
}

// rec is Rec(E) (RFC-0002 §8.2): the record of the event e.
func (e *event) rec() Record {
	r := Record{Event: e.id, Nonce: e.nonce, Key: e.key, Compromised: e.compromised, Witnesses: e.witnesses}
	if e.key != "" {
		r.Next = &Next{Threshold: e.threshold, Digests: e.digests}
	}
	return r
}

// ErrInvalidArgument is returned by SnapshotKeyEvents when identity is not
// a did:warded identifier or anchor is not an event_id. No result is
// produced.
var ErrInvalidArgument = errors.New("keylog: the identity must be a did:warded identifier and the anchor an event_id (sha256:<64 hex digits>)")

// SnapshotKeyEvents makes the key snapshot of an identity from the raw
// bytes of a key event log (RFC-0002 §8.2, steps N0–N6). anchor is the
// event_id of the last event to summarize, "" for the tip. base is the raw
// bytes of a snapshot of the same identity made earlier, nil for none: the
// log then needs only the events after it, and the new snapshot extends it
// (rolling). It is deterministic: every implementation makes the same
// bytes.
func SnapshotKeyEvents(log []byte, id, anchor string, base []byte) (SnapshotResult, error) {
	if !identity.IsDIDWarded(id) || (anchor != "" && !canonical.IsHashRef(anchor)) {
		return SnapshotResult{}, ErrInvalidArgument
	}
	fail := func(code string) (SnapshotResult, error) { return SnapshotResult{Error: &code}, nil }
	// N0. The base is a key snapshot of the identity.
	var snaps []*snapshot
	if base != nil {
		b, code := readSnapshot(base)
		if code != "" || b.identity != id {
			return fail(EKeySnapshot)
		}
		snaps = []*snapshot{b}
	}
	// N1. P1, L1 and the key event steps, with the elements of the log as
	// own elements and the base as the only supplied history. An element
	// that this verifier does not support may be an event of the identity.
	root, err := canonical.Parse(log)
	if err != nil {
		return fail(parseCode(err))
	}
	elems, ok := checkLog(root)
	if !ok {
		return fail(ESchema)
	}
	st := check(elems, nil, snaps)
	if st.Code != "" {
		return fail(st.Code)
	}
	if len(st.Notes) > 0 { // K1 marks first, then K4 marks
		return fail(st.Notes[0])
	}
	// N2, N3. The chain of the identity is established and linear.
	x := st.ids[id]
	switch {
	case x == nil:
		return fail(EKELMissing)
	case st.conflict[id]:
		return fail(EKeySnapshotConflict)
	case st.gap[id]:
		return fail(EKELMissing)
	case x.fork >= 0:
		return fail(EKELDuplicity)
	}
	// N4. The anchor.
	last := x.tip
	if anchor != "" {
		last = st.byID[anchor]
		if last == nil || last.identity != id {
			return fail(EKELMissing)
		}
	}
	// N5. The chain from the inception to the anchor, within the limits.
	if last.sequence >= MaxRecords {
		return fail(EKeySnapshotLimit)
	}
	s := Snapshot{Identity: id, Records: make([]Record, last.sequence+1)}
	for n := last; n != nil; n = n.parent {
		s.Records[n.sequence] = n.rec()
	}
	// N6. The snapshot.
	v := s.Value()
	out := canonical.Encode(v)
	if len(out) > canonical.MaxSize {
		return fail(EKeySnapshotLimit)
	}
	sid := SnapshotID(v)
	return SnapshotResult{SnapshotID: &sid, Sequence: &last.sequence, Snapshot: out}, nil
}
