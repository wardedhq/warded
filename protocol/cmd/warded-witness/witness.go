// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

// Files of a witness directory.
const (
	keyFile     = "key"       // the seed of the witness key, b64url and a newline, mode 0600
	lockFile    = "lock"      // present while sign runs
	stateDir    = "state"     // per identity, files named by the hex of its identifier
	logExt      = ".json"     // the last key events that the witness accepted: a key event log
	snapshotExt = ".snapshot" // the key snapshot of the chain that the witness accepted
	signedExt   = ".signed"   // one record per checkpoint signed, oldest first
)

const didPrefix = "did:warded:"

// witness is an open witness directory.
type witness struct {
	dir string
	did string // the did:key of sk
	sk  ed25519.PrivateKey
}

// record is what one checkpoint attested, one line of a signed file.
type record struct {
	Head     string `json:"head"`
	Sequence int64  `json:"sequence"`
	IssuedAt string `json:"issued_at"`
}

// state is what the witness holds for one identity. The snapshot is the one
// that SnapshotKeyEvents made from every key event accepted. A key event of
// the log that has no record there is one side of a fork (WO-4), or was
// written by a run that was interrupted.
type state struct {
	events   []canonical.Value // the key events of the log file
	snapshot []byte            // nil if there is none
	records  []canonical.Value // the records of the snapshot
	signed   []record          // oldest first
}

// index returns the position in the chain of the key event id, or -1.
func (s state) index(id string) int {
	return slices.IndexFunc(s.records, func(r canonical.Value) bool {
		e, _ := r.Get("event")
		return e.Str == id
	})
}

// missing merges events and returns those that have no record in the
// snapshot.
func (s state) missing(events []canonical.Value) []canonical.Value {
	return slices.DeleteFunc(keylog.Merge(events), func(e canonical.Value) bool {
		p, _ := e.Get("payload")
		return s.index(keylog.EventID(p)) >= 0
	})
}

// fork returns the sequence at which events and the chain of the identity x
// that the witness accepted hold two key events with one parent, or nil.
func (s state) fork(x string, events []canonical.Value) (*int64, error) {
	var h keylog.History
	if s.snapshot != nil {
		h.Snapshots = [][]byte{s.snapshot}
	}
	checked, err := keylog.CheckHistory(h)
	if err != nil {
		return nil, err
	}
	st := keylog.CheckWithHistory(events, checked)
	if st.Code != "" {
		return nil, nil // SnapshotKeyEvents refuses them
	}
	return st.Report(x).Fork, nil
}

// last returns the record of the last checkpoint signed, or nil.
func (s state) last() *record {
	if len(s.signed) == 0 {
		return nil
	}
	return &s.signed[len(s.signed)-1]
}

// create prepares dir as the directory of a new witness: a new key and no
// state. It fails if dir already has a key.
func create(dir string) (*witness, error) {
	if err := os.MkdirAll(filepath.Join(dir, stateDir), 0o700); err != nil {
		return nil, err
	}
	pub, sk, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, keyFile)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.WriteString(identity.EncodeB64URL(sk.Seed()) + "\n")
	if err = errors.Join(err, f.Sync(), f.Close(), syncDir(dir)); err != nil {
		return nil, errors.Join(err, os.Remove(path)) // the file is new: no key is lost
	}
	return &witness{dir: dir, did: identity.EncodeDIDKey(pub), sk: sk}, nil
}

// open reads the key of the witness directory dir. It refuses a key file
// that other users can read.
func open(dir string) (*witness, error) {
	path := filepath.Join(dir, keyFile)
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only: a close error loses nothing
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: other users can access the key (mode %04o, want 0600)", path, fi.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, 128))
	if err != nil {
		return nil, err
	}
	seed, ok := identity.DecodeB64URL(strings.TrimSuffix(string(data), "\n"))
	if !ok || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: not a witness key", path)
	}
	sk := ed25519.NewKeyFromSeed(seed)
	pub, _ := sk.Public().(ed25519.PublicKey)
	return &witness{dir: dir, did: identity.EncodeDIDKey(pub), sk: sk}, nil
}

// lock takes the lock of the directory, so that two runs of sign never
// attest two heads of one identity at once (WO-3). An interrupted run
// leaves the lock behind.
func (w *witness) lock() (unlock func(), err error) {
	path := filepath.Join(w.dir, lockFile)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("%s exists: another run is using the directory, or one was interrupted (then remove the file)", path)
	}
	if err != nil {
		return nil, err
	}
	_ = f.Close() // nothing was written
	return func() { _ = os.Remove(path) }, nil
}

// group is the key events of one identity, log by log.
type group struct {
	identity string
	logs     [][]canonical.Value
}

// splitLogs parses key event logs and returns their key events by identity,
// sorted by identifier. It rejects them all if VerifyKeyEvents finds one
// INVALID, or if one has an element of a reserved type: that may be a key
// event of any identity, so nothing can be attested (WO-1).
func splitLogs(logs [][]byte) ([]group, error) {
	byIdentity := map[string]*group{}
	for i, data := range logs {
		if res := keylog.VerifyKeyEvents(data); res.Verdict == keylog.Invalid {
			return nil, fmt.Errorf("key event log %d is %s %s", i+1, res.Verdict, *res.Error)
		}
		v, err := canonical.Parse(data)
		if err != nil {
			return nil, err
		}
		list, _ := v.Get("key_events")
		events := map[string][]canonical.Value{}
		for _, e := range list.Elems {
			x, ok := keylog.EventIdentity(e)
			if !ok {
				return nil, fmt.Errorf("key event log %d is %s %s", i+1, keylog.Indeterminate, keylog.EUnsupportedKeyEvent)
			}
			events[x] = append(events[x], e)
		}
		for x, es := range events {
			if byIdentity[x] == nil {
				byIdentity[x] = &group{identity: x}
			}
			byIdentity[x].logs = append(byIdentity[x].logs, es)
		}
	}
	groups := make([]group, 0, len(byIdentity))
	for _, g := range byIdentity {
		groups = append(groups, *g)
	}
	slices.SortFunc(groups, func(a, b group) int { return strings.Compare(a.identity, b.identity) })
	return groups, nil
}

// follow accepts the key events of g, log by log, then attests the latest
// one. It returns what attest does; an error of accept ends it.
func (w *witness) follow(g group, now func() time.Time) (cp canonical.Value, why string, err error) {
	for _, events := range g.logs {
		if err := w.accept(g.identity, events); err != nil {
			return canonical.Value{}, "", err
		}
	}
	return w.attest(g.identity, now())
}

// accept adds key events to those that the witness holds for the identity
// x, if they extend the chain that it accepted (WO-1): SnapshotKeyEvents
// makes the key snapshot of the longer chain from the events that the
// witness lacks, on top of its own snapshot (RFC-0002 §8.2). It returns an
// error, and keeps nothing, when they do not; but it keeps the two key
// events of a fork, so that every later run ends here (WO-4).
func (w *witness) accept(x string, events []canonical.Value) error {
	st, err := w.read(x)
	if err != nil {
		return err
	}
	// The key events of the log file first: they matter after a fork or an
	// interrupted run only.
	for i, part := range [][]canonical.Value{st.events, events} {
		part = st.missing(part)
		if len(part) == 0 {
			continue
		}
		fork, err := st.fork(x, part)
		if err != nil {
			return err
		}
		if fork != nil {
			if err := w.writeLog(x, &st, part); err != nil {
				return err
			}
			return fmt.Errorf("fork: two key events at sequence %d have the same parent; this witness never signs for this identity again: send %s to its holder",
				*fork, w.path(x, "*"+logExt))
		}
		made, err := keylog.SnapshotKeyEvents(canonical.Encode(keylog.Log(part...)), x, "", st.snapshot)
		if err != nil {
			return err
		}
		if made.Error != nil && i == 0 {
			return fmt.Errorf("the key events of %s give %s: part of the state was lost; remove %s and %s, then give the full history of the holder",
				w.path(x, logExt), *made.Error, w.path(x, "*"+logExt), w.path(x, snapshotExt))
		}
		if made.Error != nil {
			return fmt.Errorf("its key events give %s", *made.Error)
		}
		if err := w.writeLog(x, &st, part); err != nil {
			return err
		}
		if err := replaceFile(w.path(x, snapshotExt), made.Snapshot); err != nil {
			return err
		}
		if err := st.setSnapshot(made.Snapshot); err != nil {
			return err
		}
	}
	return nil
}

// attest signs a checkpoint of the latest key event that the witness
// accepted for the identity x, at the time now (WO-2 to WO-6). It returns
// the checkpoint; or, in why, the reason for which the witness has nothing
// to attest; or an error when it must not sign, or cannot read or store its
// state.
func (w *witness) attest(x string, now time.Time) (cp canonical.Value, why string, err error) {
	none := canonical.Value{}
	st, err := w.read(x)
	if err != nil {
		return none, "", err
	}
	if len(st.records) == 0 {
		return none, "", errors.New("the witness holds no key event of it")
	}
	sequence := len(st.records) - 1
	head, _ := st.records[sequence].Get("event")
	tip := head.Str
	// WO-3, WO-5: the snapshot is one chain, so if it holds the last head
	// signed its tip is that head or one of its descendants. If it does not,
	// part of the state was lost.
	last := st.last()
	if last != nil && st.index(last.Head) < 0 {
		return none, "", fmt.Errorf("the key events that the witness holds lack %s, the head of the last checkpoint signed: the state was lost, give the full history of the holder", last.Head)
	}
	// WO-2.
	if !designates(st.records[sequence], w.did) {
		if sequence == 0 || !designates(st.records[sequence-1], w.did) {
			return none, "neither its latest key event nor the parent of that event designates this witness", nil
		}
		if last != nil && last.Head == tip {
			return none, "its latest key event removed this witness, which already attested it", nil
		}
	}
	// WO-6: the current second has begun, so issued_at is not in the future.
	at := now.UTC().Format("2006-01-02T15:04:05Z")
	if !canonical.IsTimestamp(at) {
		return none, "", fmt.Errorf("the clock reads %s, which is not a timestamp", at)
	}
	if last != nil && at < last.IssuedAt {
		return none, "", fmt.Errorf("the clock reads %s, before the last checkpoint signed (%s)", at, last.IssuedAt)
	}
	// WO-5: the record is on disk before the checkpoint exists.
	if err := w.writeSigned(x, append(st.signed, record{Head: tip, Sequence: int64(sequence), IssuedAt: at})); err != nil {
		return none, "", err
	}
	return keylog.SignCheckpoint(keylog.NewCheckpoint(x, int64(sequence), tip, w.did, at), w.sk), "", nil
}

// designates reports whether the key event that the record r summarizes
// lists the did:key did in its witnesses.
func designates(r canonical.Value, did string) bool {
	ws, _ := r.Get("witnesses")
	keys, _ := ws.Get("keys")
	return slices.ContainsFunc(keys.Elems, func(k canonical.Value) bool { return k.Str == did })
}

// path returns the path of the state file of the identity x with the
// extension ext.
func (w *witness) path(x, ext string) string {
	return filepath.Join(w.dir, stateDir, strings.TrimPrefix(x, didPrefix)+ext)
}

// read reads the state of the identity x, empty if the witness has none.
func (w *witness) read(x string) (state, error) {
	var st state
	path := w.path(x, snapshotExt)
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return state{}, err
	}
	if err == nil {
		if err := st.setSnapshot(data); err != nil {
			return state{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	path = w.path(x, logExt)
	data, err = os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return state{}, err
	}
	if err == nil {
		v, err := canonical.Parse(data)
		if err != nil {
			return state{}, fmt.Errorf("%s: %w", path, err)
		}
		list, _ := v.Get("key_events")
		st.events = list.Elems
	}
	path = w.path(x, signedExt)
	data, err = os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return st, nil
		}
		return state{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	for {
		var r record
		if err := dec.Decode(&r); errors.Is(err, io.EOF) {
			return st, nil
		} else if err != nil {
			return state{}, fmt.Errorf("%s: %w", path, err)
		}
		if !canonical.IsHashRef(r.Head) || !canonical.IsTimestamp(r.IssuedAt) {
			return state{}, fmt.Errorf("%s: damaged record", path)
		}
		st.signed = append(st.signed, r)
	}
}

// setSnapshot makes data, a key snapshot, that of s.
func (s *state) setSnapshot(data []byte) error {
	if c := keylog.CheckKeySnapshot(data); c.Error != nil {
		return fmt.Errorf("not a key snapshot: %s", *c.Error)
	}
	v, err := canonical.Parse(data)
	if err != nil {
		return err
	}
	records, _ := v.Get("records")
	s.snapshot, s.records = data, records.Elems
	return nil
}

// writeLog adds events to the log file of the identity x and to st, its
// state. A key event log is limited (RFC-0002 §8): when events do not fit,
// the file is kept as <hex>-<n>.json, where n counts from 1, and a new one
// holds events alone.
func (w *witness) writeLog(x string, st *state, events []canonical.Value) error {
	all := keylog.Merge(slices.Concat(st.events, events))
	if len(all) == len(st.events) {
		return nil
	}
	log := canonical.Encode(keylog.Log(all...))
	if len(all) > keylog.MaxEvents || len(log) > canonical.MaxSize {
		for n := 1; ; n++ {
			full := w.path(x, fmt.Sprintf("-%d%s", n, logExt))
			if _, err := os.Lstat(full); err == nil {
				continue
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if err := os.Rename(w.path(x, logExt), full); err != nil {
				return err
			}
			break
		}
		all, log = events, canonical.Encode(keylog.Log(events...))
	}
	if err := replaceFile(w.path(x, logExt), log); err != nil {
		return err
	}
	st.events = all
	return nil
}

// writeSigned stores the records of the checkpoints signed for x.
func (w *witness) writeSigned(x string, signed []record) error {
	var buf bytes.Buffer
	for _, r := range signed {
		if err := writeJSON(&buf, r); err != nil {
			return err
		}
	}
	return replaceFile(w.path(x, signedExt), buf.Bytes())
}

// summary is what show prints for one identity.
type summary struct {
	Identity string  `json:"identity"`
	Head     *string `json:"head"`
	Sequence *int64  `json:"sequence"`
	IssuedAt *string `json:"issued_at"`
	Fork     *int64  `json:"fork"`
}

// summaries returns one summary per identity that has a state, sorted.
func (w *witness) summaries() ([]summary, error) {
	entries, err := os.ReadDir(filepath.Join(w.dir, stateDir))
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		ext := filepath.Ext(e.Name())
		x := didPrefix + strings.TrimSuffix(e.Name(), ext)
		if (ext == logExt || ext == snapshotExt || ext == signedExt) && identity.IsDIDWarded(x) {
			ids = append(ids, x)
		}
	}
	slices.Sort(ids)
	out := []summary{}
	for _, x := range slices.Compact(ids) {
		st, err := w.read(x)
		if err != nil {
			return nil, err
		}
		s := summary{Identity: x}
		if last := st.last(); last != nil {
			s.Head, s.Sequence, s.IssuedAt = &last.Head, &last.Sequence, &last.IssuedAt
		}
		if s.Fork, err = st.fork(x, st.missing(st.events)); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// replaceFile replaces the file at path by one with the given content, or
// creates it (mode 0600). When it returns nil the content is on disk; a
// failure or a crash leaves the old content.
func replaceFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return syncDir(dir)
}

// syncDir flushes the entries of a directory to disk, where the system
// allows it.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil // a directory cannot be flushed there
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
