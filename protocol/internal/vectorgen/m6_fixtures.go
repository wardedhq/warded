// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
)

// continuityDir is the directory of the warded/0.7 continuity fixtures
// (testvectors/continuity/warded-0.7, RFC-0004 §4.1.1 S5). main sets it
// from -continuity (default: <out>/continuity/warded-0.7); the tests set
// it in TestMain. The fixtures are inputs of the generator, never its
// output: it reads and checks them, and writes nothing there.
var continuityDir string

// fixturesSpec is the protocol version of the fixtures in continuityDir:
// the previous member of the continuity set (RFC-0004 §4.1).
const fixturesSpec = "warded/0.7"

// fixtureRef is the value of the optional fixture member of a vector
// descriptor (testvectors/README.md, "Continuity fixtures"): the
// fixture's directory under testvectors/ and its name in manifest.json.
func fixtureRef(name string) string { return "continuity/warded-0.7/" + name }

// fixture is one frozen warded/0.7 agreement object (testvectors/README.md,
// "Continuity fixtures"): its canonical bytes as stored, the parsed value,
// and the manifest's identifiers, checked by loadFixtures.
type fixture struct {
	name     string
	bytes    []byte
	value    canonical.Value
	vid, aid string
	version  int64
	// keyEvents are the key events stored beside the agreement (F3), in
	// their order; nil when the manifest names none.
	keyEvents []canonical.Value
}

// fixtures holds F1–F5 (testvectors/README.md, "Continuity fixtures").
type fixtures struct {
	F1, F2, F3, F4, F5 fixture
}

// manifest is testvectors/continuity/warded-0.7/manifest.json.
type manifest struct {
	Spec         string `json:"spec"`
	Description  string `json:"description"`
	SourceCommit string `json:"source_commit"`
	HashTag      string `json:"hash_tag"`
	Fixtures     []struct {
		Name        string `json:"name"`
		File        string `json:"file"`
		SHA256      string `json:"sha256"`
		VersionID   string `json:"version_id"`
		AgreementID string `json:"agreement_id"`
		Version     int64  `json:"version"`
		Source      string `json:"source"`
		Member      string `json:"member"`
		KeyEvents   *struct {
			File   string `json:"file"`
			SHA256 string `json:"sha256"`
			Member string `json:"member"`
		} `json:"key_events"`
	} `json:"fixtures"`
}

// loadFixtures reads the fixtures of dir and checks, for each one, its
// SHA-256 against the manifest, that it is stored in canonical form, its
// spec (warded/0.7), its version, and that hashref(warded/v1/agreement-
// version, bytes) is the manifest's version_id; then the links between
// them: F2's base is vid(F1) and F2's agreement_id is F1's; a version 1
// has agreement_id = version_id; F3's key events are the inceptions of
// alice-w and bob-w that this generator builds (so that the identities of
// F3 are test identities whose keys it holds).
func (g *gen) loadFixtures(dir string) (fixtures, error) {
	var out fixtures
	if dir == "" {
		return out, fmt.Errorf("continuity fixtures: no directory (set -continuity)")
	}
	mb, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return out, fmt.Errorf("continuity fixtures: %w", err)
	}
	var m manifest
	if err := json.Unmarshal(mb, &m); err != nil {
		return out, fmt.Errorf("continuity fixtures: manifest.json: %w", err)
	}
	if m.Spec != fixturesSpec || m.HashTag != agreement.TagAgreementVersion {
		return out, fmt.Errorf("continuity fixtures: manifest spec %q, hash_tag %q", m.Spec, m.HashTag)
	}
	read := func(file, sum string) ([]byte, canonical.Value, error) {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			return nil, canonical.Value{}, err
		}
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != sum {
			return nil, canonical.Value{}, fmt.Errorf("%s: sha256 %x, manifest %s", file, h, sum)
		}
		c, err := canonical.Canonicalize(b)
		if err != nil || !bytes.Equal(c, b) {
			return nil, canonical.Value{}, fmt.Errorf("%s: not stored in canonical form", file)
		}
		v, err := canonical.Parse(b)
		return b, v, err
	}
	byName := map[string]*fixture{"F1": &out.F1, "F2": &out.F2, "F3": &out.F3, "F4": &out.F4, "F5": &out.F5}
	for _, e := range m.Fixtures {
		f, ok := byName[e.Name]
		if !ok || f.name != "" {
			return out, fmt.Errorf("continuity fixtures: unexpected or repeated fixture %q", e.Name)
		}
		b, v, err := read(e.File, e.SHA256)
		if err != nil {
			return out, fmt.Errorf("continuity fixtures: %w", err)
		}
		spec, _ := v.Get("spec")
		ver, _ := v.Get("version")
		if spec.Str != fixturesSpec || ver.Kind != canonical.KindNumber || ver.Int != e.Version {
			return out, fmt.Errorf("continuity fixtures: %s: spec %q, version %d", e.Name, spec.Str, ver.Int)
		}
		if vid := agreement.VersionID(v); vid != e.VersionID {
			return out, fmt.Errorf("continuity fixtures: %s: version_id %s, manifest %s", e.Name, vid, e.VersionID)
		}
		*f = fixture{name: e.Name, bytes: b, value: v, vid: e.VersionID, aid: e.AgreementID, version: e.Version}
		if e.KeyEvents != nil {
			_, kv, err := read(e.KeyEvents.File, e.KeyEvents.SHA256)
			if err != nil {
				return out, fmt.Errorf("continuity fixtures: %w", err)
			}
			if kv.Kind != canonical.KindArray {
				return out, fmt.Errorf("continuity fixtures: %s: key events are not an array", e.Name)
			}
			f.keyEvents = kv.Elems
		}
	}
	for name, f := range byName {
		if f.name == "" {
			return out, fmt.Errorf("continuity fixtures: %s missing from the manifest", name)
		}
		if f.version == 1 && f.aid != f.vid {
			return out, fmt.Errorf("continuity fixtures: %s: a version 1 whose agreement_id is not its version_id", name)
		}
	}
	if base, _ := out.F2.value.Get("base"); base.Str != out.F1.vid || out.F2.aid != out.F1.aid {
		return out, fmt.Errorf("continuity fixtures: F2 is not version 2 of F1")
	}
	inc := []canonical.Value{g.incs["alice-w"].env, g.incs["bob-w"].env}
	if len(out.F3.keyEvents) != len(inc) {
		return out, fmt.Errorf("continuity fixtures: F3 has %d key events", len(out.F3.keyEvents))
	}
	for i, e := range out.F3.keyEvents {
		if !bytes.Equal(canonical.Encode(e), canonical.Encode(inc[i])) {
			return out, fmt.Errorf("continuity fixtures: F3 key event %d is not the inception of the test identity", i)
		}
	}
	return out, nil
}
