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
	keyFile   = "key"     // the seed of the witness key, b64url and a newline, mode 0600
	lockFile  = "lock"    // present while sign runs
	stateDir  = "state"   // per identity, two files named by the hex of its identifier
	logExt    = ".json"   // the key events the witness accepted: a key event log
	signedExt = ".signed" // one record per checkpoint signed, oldest first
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

// state is what the witness holds for one identity.
type state struct {
	log    []byte            // the bytes of the log file, nil if there is none
	events []canonical.Value // its key events
	signed []record          // oldest first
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

// group is the key events of one identity.
type group struct {
	identity string
	events   []canonical.Value
}

// splitLog parses a key event log and returns its key events by identity,
// sorted by identifier. It rejects a log that VerifyKeyEvents finds
// INVALID, and one with an element of a reserved type: that may be a key
// event of any identity, so nothing can be attested (WO-1).
func splitLog(data []byte) ([]group, error) {
	if res := keylog.VerifyKeyEvents(data); res.Verdict == keylog.Invalid {
		return nil, fmt.Errorf("the key event log is %s", outcome(res))
	}
	v, err := canonical.Parse(data)
	if err != nil {
		return nil, err
	}
	list, _ := v.Get("key_events")
	events := map[string][]canonical.Value{}
	var ids []string
	for _, e := range list.Elems {
		x, ok := keylog.EventIdentity(e)
		if !ok {
			return nil, fmt.Errorf("the key event log is %s %s", keylog.Indeterminate, keylog.EUnsupportedKeyEvent)
		}
		if events[x] == nil {
			ids = append(ids, x)
		}
		events[x] = append(events[x], e)
	}
	slices.Sort(ids)
	groups := make([]group, len(ids))
	for i, x := range ids {
		groups[i] = group{identity: x, events: events[x]}
	}
	return groups, nil
}

// outcome renders the verdict and the code of a key event log result.
func outcome(res keylog.Result) string {
	if res.Error == nil {
		return res.Verdict
	}
	return res.Verdict + " " + *res.Error
}

// attest merges events into the key events that the witness holds for the
// identity x and signs a checkpoint of the latest one at the time now
// (WO-1 to WO-6). It returns the checkpoint; or, in why, the reason for
// which the witness has nothing to attest; or an error when it must not
// sign, or cannot read or store its state.
func (w *witness) attest(x string, events []canonical.Value, now time.Time) (cp canonical.Value, why string, err error) {
	none := canonical.Value{}
	st, err := w.read(x)
	if err != nil {
		return none, "", err
	}
	merged := keylog.Merge(slices.Concat(st.events, events))
	log := canonical.Encode(keylog.Log(merged...))
	res := keylog.VerifyKeyEvents(log)
	i := slices.IndexFunc(res.Identities, func(r keylog.IdentityReport) bool { return r.Identity == x })

	// WO-4: both events stay in the state, so every later run ends here.
	if i >= 0 && res.Identities[i].Fork != nil {
		if err := w.writeLog(x, st, log); err != nil {
			return none, "", err
		}
		return none, "", fmt.Errorf("fork: two key events at sequence %d have the same parent; this witness never signs for this identity again: send %s to its holder",
			*res.Identities[i].Fork, w.path(x, logExt))
	}
	// WO-1: anything but one valid chain is refused, and not kept.
	if res.Verdict != keylog.Valid || i < 0 {
		return none, "", fmt.Errorf("its key event log is %s", outcome(res))
	}
	tip, sequence := *res.Identities[i].Tip, *res.Identities[i].Sequence
	payloads := map[string]canonical.Value{}
	for _, e := range merged {
		p, _ := e.Get("payload")
		payloads[keylog.EventID(p)] = p
	}
	// WO-3, WO-5: the log is one chain, so if it holds the last head signed
	// its tip is that head or one of its descendants. If it does not, part
	// of the state was lost.
	last := st.last()
	if last != nil {
		if _, ok := payloads[last.Head]; !ok {
			return none, "", fmt.Errorf("its key event log lacks %s, the head of the last checkpoint signed: the state was lost, give the full log of the holder", last.Head)
		}
	}
	if err := w.writeLog(x, st, log); err != nil {
		return none, "", err
	}
	// WO-2.
	if !designates(payloads[tip], w.did) {
		prev, _ := payloads[tip].Get("prev")
		if !designates(payloads[prev.Str], w.did) {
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
	if err := w.writeSigned(x, append(st.signed, record{Head: tip, Sequence: sequence, IssuedAt: at})); err != nil {
		return none, "", err
	}
	return keylog.SignCheckpoint(keylog.NewCheckpoint(x, sequence, tip, w.did, at), w.sk), "", nil
}

// designates reports whether the key event payload p lists the did:key
// did in its witnesses.
func designates(p canonical.Value, did string) bool {
	ws, _ := p.Get("witnesses")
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
	path := w.path(x, logExt)
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return state{}, err
	}
	if err == nil {
		v, err := canonical.Parse(data)
		if err != nil {
			return state{}, fmt.Errorf("%s: %w", path, err)
		}
		list, _ := v.Get("key_events")
		st.log, st.events = data, list.Elems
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

// writeLog stores log as the key event log of the identity x, unless st,
// its state, already holds these bytes.
func (w *witness) writeLog(x string, st state, log []byte) error {
	if bytes.Equal(st.log, log) {
		return nil
	}
	return replaceFile(w.path(x, logExt), log)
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
		if (ext == logExt || ext == signedExt) && identity.IsDIDWarded(x) {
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
		for _, r := range keylog.VerifyKeyEvents(st.log).Identities {
			if r.Identity == x {
				s.Fork = r.Fork
			}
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
