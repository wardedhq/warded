// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

const committed = "../../../testvectors"

// TestRegenerationIsByteIdentical regenerates every vector into a
// temporary directory and requires byte-identical output to the committed
// files (and no extra or missing files).
func TestRegenerationIsByteIdentical(t *testing.T) {
	tmp := t.TempDir()
	if err := generate(tmp); err != nil {
		t.Fatal(err)
	}
	gen := listFiles(t, tmp)
	com := listFiles(t, committed)
	for p, b := range gen {
		c, ok := com[p]
		if !ok {
			t.Errorf("missing from committed vectors: %s", p)
			continue
		}
		if !bytes.Equal(b, c) {
			t.Errorf("differs from committed vectors: %s", p)
		}
	}
	for p := range com {
		if _, ok := gen[p]; !ok {
			t.Errorf("stale committed file: %s", p)
		}
	}
}

// listFiles returns index.json, keys.json and everything under
// canonical/ and agreement/.
func listFiles(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, f := range []string{"index.json", "keys.json"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		out[f] = b
	}
	for _, sub := range []string{"canonical", "agreement"} {
		err := filepath.WalkDir(filepath.Join(root, sub), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			out[filepath.ToSlash(rel)] = b
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// TestCoverage checks the parts of the README coverage list that can be
// checked mechanically: every RFC-0004 §11 error code and every category.
func TestCoverage(t *testing.T) {
	g := newGen()
	codes := map[string]bool{}
	cats := map[string]bool{}
	for _, v := range g.agreementVectors() {
		cats[v.category] = true
		if v.exp.Error != nil {
			codes[*v.exp.Error] = true
		}
		if v.at == "" {
			t.Errorf("%s: no verification time", v.name)
		}
	}
	for _, c := range []string{"E_SIZE", "E_UTF8", "E_JSON", "E_STRING", "E_NUMBER", "E_DUPLICATE_KEY", "E_DEPTH",
		"E_SCHEMA", "E_DUPLICATE_PARTICIPANT", "E_KEY", "E_UNKNOWN_PARTICIPANT", "E_VALIDITY", "E_WRONG_AGREEMENT",
		"E_NOT_PARTICIPANT", "E_ROLE_MISMATCH", "E_DUPLICATE_CONSENT", "E_SIGNER_MISMATCH", "E_SIGNATURE_ENCODING",
		"E_SIGNATURE", "E_UNSUPPORTED_SPEC", "E_UNSUPPORTED_VERSION", "E_UNSUPPORTED_CONSENT_RULE", "E_UNSUPPORTED_ALG",
		"E_CONSENT_MISSING"} {
		if !codes[c] {
			t.Errorf("no agreement vector for %s", c)
		}
	}
	for _, c := range []string{"valid", "invalid", "indeterminate", "adversarial"} {
		if !cats[c] {
			t.Errorf("no agreement vector in category %s", c)
		}
	}
	ccodes := map[string]bool{}
	for _, v := range canonicalVectors() {
		ccodes[v.err] = true
		if (v.err == "") != (v.output != nil) {
			t.Errorf("%s: output must be present exactly when valid", v.name)
		}
	}
	for _, c := range []string{"", "E_SIZE", "E_UTF8", "E_JSON", "E_STRING", "E_NUMBER", "E_DUPLICATE_KEY", "E_DEPTH"} {
		if !ccodes[c] {
			t.Errorf("no canonical vector for %q", c)
		}
	}
	names := map[string]bool{}
	for _, v := range canonicalVectors() {
		if names["c/"+v.name] {
			t.Errorf("duplicate name %s", v.name)
		}
		names["c/"+v.name] = true
	}
	for _, v := range g.agreementVectors() {
		if names["a/"+v.name] {
			t.Errorf("duplicate name %s", v.name)
		}
		names["a/"+v.name] = true
	}
}
