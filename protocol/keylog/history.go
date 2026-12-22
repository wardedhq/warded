// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/wardedhq/warded/protocol/canonical"
)

// History is the key history that a verifier supplies beside a bundle
// (RFC-0002 §1, §6.6): the raw bytes of key event logs (§8), in order, and
// of key snapshots (§5.12). It is an input of the algorithms, like the
// verification time, and is never read from a bundle. The zero value
// supplies none.
//
// The logs are self-authenticating: their events count as if they were in
// the bundle. A snapshot is a trust input: supply only snapshots made by
// SnapshotKeyEvents from logs you hold, or by a source you trust with
// everything about the identity.
type History struct {
	Logs      [][]byte
	Snapshots [][]byte
}

// CheckedHistory is a History that passed H1–H6. It is not modified by the
// runs that use it.
type CheckedHistory struct {
	elems []supplied
	snaps []*snapshot
}

// ErrInvalidHistory is returned, wrapped with the failing check, when a
// supplied key history fails one of H1–H6 (RFC-0002 §6.6). It is a usage
// error: no result is produced (RFC-0004 §8.1).
var ErrInvalidHistory = errors.New("keylog: invalid key history")

// CheckHistory runs H1–H6 (RFC-0002 §6.6) on h. They read only h, never a
// bundle or a time.
func CheckHistory(h History) (*CheckedHistory, error) {
	fail := func(format string, args ...any) (*CheckedHistory, error) {
		return nil, fmt.Errorf("%w: %s", ErrInvalidHistory, fmt.Sprintf(format, args...))
	}
	// H1. Counts.
	if len(h.Logs) > MaxSuppliedLogs || len(h.Snapshots) > MaxSnapshots {
		return fail("H1: %d key event logs and %d key snapshots (at most %d and %d)",
			len(h.Logs), len(h.Snapshots), MaxSuppliedLogs, MaxSnapshots)
	}
	// H2. Each log passes P1 and L1.
	var elems []canonical.Value
	for i, b := range h.Logs {
		root, err := canonical.Parse(b)
		if err != nil {
			return fail("H2: key event log %d: %s", i+1, parseCode(err))
		}
		list, ok := checkLog(root)
		if !ok {
			return fail("H2: key event log %d: not a key event log (%s)", i+1, ESchema)
		}
		elems = append(elems, list...)
	}
	// H3. Each snapshot passes CheckKeySnapshot; one snapshot per identity,
	// one record per event.
	out := &CheckedHistory{}
	identities, events := map[string]bool{}, map[string]bool{}
	for i, b := range h.Snapshots {
		s, code := readSnapshot(b)
		if code != "" {
			return fail("H3: key snapshot %d: %s", i+1, code)
		}
		if identities[s.identity] {
			return fail("H3: two key snapshots of %s", s.identity)
		}
		identities[s.identity] = true
		for _, r := range s.records {
			if events[r.id] {
				return fail("H3: two key snapshots have a record of the event %s", r.id)
			}
			events[r.id] = true
		}
		out.snaps = append(out.snaps, s)
	}
	// H4. K1–K7 over the elements of all logs as one list, with K3 replaced:
	// an identical copy of an earlier element is merged, a different copy of
	// the same event fails.
	copies := map[string][]byte{}
	for _, e := range elems {
		ev, code := readElement(e)
		switch code {
		case "":
		case EUnsupportedKeyEvent:
			out.elems = append(out.elems, supplied{})
			continue
		default:
			return fail("H4: a supplied key event fails K1–K2: %s", code)
		}
		c := canonical.Encode(e)
		if first, ok := copies[ev.id]; ok {
			if !bytes.Equal(first, c) {
				return fail("H4: two different copies of the event %s (merge them first)", ev.id)
			}
			continue
		}
		copies[ev.id] = c
		out.elems = append(out.elems, supplied{ev: ev})
	}
	// H5. Volume, before the signatures are verified.
	if len(out.elems) > MaxSuppliedEvents {
		return fail("H5: %d supplied key events (at most %d)", len(out.elems), MaxSuppliedEvents)
	}
	for i := range out.elems {
		s := &out.elems[i]
		if s.ev == nil {
			continue
		}
		switch code := signaturesAndInception(s.ev); code {
		case "":
		case EUnsupportedAlg:
			s.marked = true
		default:
			return fail("H4: the supplied event %s: %s", s.ev.id, code)
		}
	}
	// H6. The history run: K8, K8a, KC and K9 over the history alone. A
	// dangling rotation and a fork are information, not defects.
	st := check(nil, out.elems, out.snaps)
	if st.Code != "" {
		return fail("H6: the supplied key events: %s", st.Code)
	}
	if len(st.conflict) > 0 {
		return fail("H6: the supplied key events contradict a key snapshot (%s) of %s",
			EKeySnapshotConflict, sortedKeys(st.conflict)[0])
	}
	for i := range out.elems {
		if s := &out.elems[i]; s.ev != nil && !s.marked {
			_, s.proven = st.byID[s.ev.id]
		}
	}
	return out, nil
}
