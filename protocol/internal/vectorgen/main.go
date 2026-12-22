// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Command vectorgen regenerates the Warded conformance vectors (M1, M2, M3,
// M4, M2b, M5 and M6, protocol version warded/0.8) deterministically:
//
//	go run ./internal/vectorgen -out ../testvectors
//
// It writes canonical/, agreement/, negotiation/, keys/, request/,
// snapshots/, index.json and keys.json under the output directory, and
// removes stale NNN-* vector directories under these six category
// directories only. It reads, and never writes, the frozen
// warded/0.7 continuity fixtures (RFC-0004 §4.1.1 S5) of
// <out>/continuity/warded-0.7, or of the directory given by -continuity,
// and fails if any of them differs from its manifest.
//
// Expected results are written by hand in this generator from the
// specification. They are never obtained by running the verifier or the
// canonicalizer, so that the vectors test those implementations instead of
// mirroring them. Identifiers (agreement_id, version_id, delegation_id) in
// expected results are computed with the agreement and authority package
// hash functions; negotiation_id and event_id with the negotiation package;
// key event identifiers, did:warded identifiers, commitments, seals and
// snapshot_ids with the keylog package; request_id and arguments digests
// with the request package. Before writing anything, the generator runs the
// reference verifier over every agreement, negotiation, key event log,
// request and snapshots vector, with the key history it supplies, and fails
// if any result differs from the hand-written expectation.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
)

func main() {
	out := flag.String("out", "", "output directory (the testvectors directory)")
	cont := flag.String("continuity", "", "directory of the warded/0.7 continuity fixtures (default <out>/continuity/warded-0.7)")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "usage: vectorgen -out <testvectors-dir> [-continuity <fixtures-dir>]")
		os.Exit(64)
	}
	continuityDir = *cont
	if continuityDir == "" {
		continuityDir = filepath.Join(*out, "continuity", "warded-0.7")
	}
	defer func() {
		// newGen panics when a continuity fixture differs from its
		// manifest.
		if r := recover(); r != nil {
			fmt.Fprintln(os.Stderr, r)
			os.Exit(1)
		}
	}()
	if err := generate(*out); err != nil {
		fmt.Fprintln(os.Stderr, "vectorgen:", err)
		os.Exit(1)
	}
}

// canonVector is one canonicalization vector. Output is the expected
// canonical bytes, written by hand; it is nil when err is set.
type canonVector struct {
	name     string
	desc     string
	category string
	input    []byte
	err      string // "" when valid
	output   []byte
}

// agrVector is one verification vector. fixture, when set, names the
// continuity fixture whose agreement_id the expected result carries
// (testvectors/README.md, "Continuity fixtures"). history is the supplied
// key history. With usageError, no result is expected (exp is unset).
type agrVector struct {
	name       string
	desc       string
	category   string
	invariants []string
	at         string
	bundle     []byte
	exp        expected
	fixture    string
	history    vecHistory
	usageError bool
}

// keyVector is one key event log vector (RFC-0002 §8): no verification
// time.
type keyVector struct {
	name       string
	desc       string
	category   string
	invariants []string
	log        []byte
	exp        keyExpected
}

// keyExpected is the VerifyKeyEvents result (RFC-0002 §8), without
// detail. Identities is nil (null) when the verdict is INVALID.
type keyExpected struct {
	Verdict    string     `json:"verdict"`
	Error      *string    `json:"error"`
	Identities []idReport `json:"identities"`
}

// expected is the RFC-0004 §9.3 result, without detail.
type expected struct {
	Verdict              string       `json:"verdict"`
	Error                *string      `json:"error"`
	AgreementID          *string      `json:"agreement_id"`
	VersionID            *string      `json:"version_id"`
	Lineage              []string     `json:"lineage"`
	DependsOn            []depEntry   `json:"depends_on"`
	State                *string      `json:"state"`
	MissingConsents      []string     `json:"missing_consents"`
	Window               *string      `json:"window"`
	KeyRevocation        string       `json:"key_revocation"`
	Identities           []idReport   `json:"identities"`
	KeyBasis             []basisEntry `json:"key_basis"`
	KeyFreshness         []freshEntry `json:"key_freshness"`
	KeySnapshots         []string     `json:"key_snapshots"`
	DelegationRevocation *string      `json:"delegation_revocation"`
	Authority            []authEntry  `json:"authority"`
	DependencyCheck      string       `json:"dependency_check"`
	Supersession         string       `json:"supersession"`
}

// idReport is an identity report (RFC-0002 §7.5). Tip, Sequence, Terminal
// and Fork are nil (null) when the identity has no resolved inception;
// Fork also when it has no fork.
type idReport struct {
	Identity    string   `json:"identity"`
	Tip         *string  `json:"tip"`
	Sequence    *int64   `json:"sequence"`
	Terminal    *bool    `json:"terminal"`
	Fork        *int64   `json:"fork"`
	Compromised []string `json:"compromised"`
}

// basisEntry is one key_basis entry (RFC-0002 §7.5).
type basisEntry struct {
	Actor string `json:"actor"`
	Key   string `json:"key"`
	Basis string `json:"basis"`
}

// depEntry is one element of the depends_on echo (RFC-0004 §9.3): the
// agreement's own entry, with version only when the entry pins one.
type depEntry struct {
	Agreement string `json:"agreement"`
	Version   string `json:"version,omitempty"`
}

// The constant members of every RFC-0004 result (RFC-0004 §9.3), and the
// key_revocation of every result that relies on a did:key actor, or on no
// actor, or is INVALID or halted (RFC-0002 §9.4).
const (
	keyRevocation   = "unsupported"
	dependencyCheck = "unsupported"
	supersession    = "unchecked"
)

// authEntry is one authority entry (RFC-0003 §10.3). A nil StatusTimes
// element is a check=none link.
type authEntry struct {
	Participant string    `json:"participant"`
	Signer      string    `json:"signer"`
	Chain       []string  `json:"chain"`
	StatusTimes []*string `json:"status_times"`
}

func ptr(s string) *string { return &s }

// expInvalid: INVALID results carry only the error code (§9.3 table);
// identities and key_basis are null.
func expInvalid(code string) expected {
	return expected{Verdict: "INVALID", Error: ptr(code), KeyRevocation: keyRevocation,
		DependencyCheck: dependencyCheck, Supersession: supersession}
}

// expValid: a version 1 (agreement_id = version_id, lineage [], no
// depends_on), ACCEPTED, no missing consents, the given window, no
// counted delegated consent, no did:warded judged (identities and
// key_basis []). lineageOf and withDeps adapt it to a version n >= 2 and
// to a depends_on member; withKeys to did:warded actors.
func expValid(id, window string) expected {
	return expected{Verdict: "VALID", AgreementID: ptr(id), VersionID: ptr(id), Lineage: []string{}, DependsOn: []depEntry{},
		State: ptr("ACCEPTED"), MissingConsents: []string{}, Window: ptr(window), KeyRevocation: keyRevocation,
		Identities: []idReport{}, KeyBasis: []basisEntry{},
		DelegationRevocation: ptr("none"), Authority: []authEntry{}, DependencyCheck: dependencyCheck, Supersession: supersession}
}

// expIndet: INDETERMINATE with the first noted reason. id is "" when the
// run halted at B1 (identifiers, lineage, depends_on, identities,
// key_basis, delegation_revocation and authority are null); otherwise it
// is the version_id and agreement_id of a version 1 (use lineageOf for a
// version n >= 2). missing is nil when R2 did not run (then state is
// null), otherwise the state is PROPOSED. A run that did not halt and
// counted no delegated consent has delegation_revocation "none" and
// authority [], and, judging no did:warded, identities and key_basis [].
func expIndet(code, id string, missing []string) expected {
	e := expected{Verdict: "INDETERMINATE", Error: ptr(code), KeyRevocation: keyRevocation,
		DependencyCheck: dependencyCheck, Supersession: supersession}
	if id != "" {
		e.AgreementID, e.VersionID = ptr(id), ptr(id)
		e.Lineage, e.DependsOn = []string{}, []depEntry{}
		e.Identities, e.KeyBasis = []idReport{}, []basisEntry{}
		e.DelegationRevocation, e.Authority = ptr("none"), []authEntry{}
	}
	if missing != nil {
		e.State = ptr("PROPOSED")
		e.MissingConsents = missing
	}
	return e
}

// expLineageMissing: the run halted at A7.1 (RFC-0004 §9.3): version_id
// set (A6), everything else null.
func expLineageMissing(vid string) expected {
	e := expIndet("E_LINEAGE_MISSING", "", nil)
	e.VersionID = ptr(vid)
	return e
}

// lineageOf returns the non-halted result e of a version n >= 2 whose
// lineage elements have the given version_ids (versions 1 to n-1): its
// agreement_id is the first of them and its lineage all of them (RFC-0004
// A7.5, §9.3).
func lineageOf(e expected, lineage ...string) expected {
	e.AgreementID = ptr(lineage[0])
	e.Lineage = append([]string{}, lineage...)
	return e
}

// withDeps returns the non-halted result e with the depends_on echo deps.
func withDeps(e expected, deps ...depEntry) expected {
	e.DependsOn = append([]depEntry{}, deps...)
	return e
}

// withAuth returns e with delegation_revocation dr and the given authority
// entries (in participants order, as written by the caller).
func withAuth(e expected, dr string, entries ...authEntry) expected {
	e.DelegationRevocation = ptr(dr)
	e.Authority = append([]authEntry{}, entries...)
	return e
}

var vectorDir = regexp.MustCompile(`^[0-9]{3}-`)

// categories are the directories of generated vectors, in the order of
// index.json.
var categories = []string{"canonical", "agreement", "negotiation", "keys", "request", "snapshots"}

func generate(out string) error {
	g := newGen()
	cvs := canonicalVectors()
	avs := g.agreementVectors()
	nvs := g.negotiationVectors()
	kvs := g.keyVectors()
	rvs := g.requestVectors()
	svs := g.snapshotVectors()
	if err := checkAgainstVerifier(avs, nvs, kvs, rvs...); err != nil {
		return err
	}
	if err := checkSnapshotVectors(svs); err != nil {
		return err
	}

	index := struct {
		Spec        string   `json:"spec"`
		Canonical   []string `json:"canonical"`
		Agreement   []string `json:"agreement"`
		Negotiation []string `json:"negotiation"`
		Keys        []string `json:"keys"`
		Request     []string `json:"request"`
		Snapshots   []string `json:"snapshots"`
		Continuity  []string `json:"continuity"`
	}{Spec: agreement.Spec, Canonical: []string{}, Agreement: []string{}, Negotiation: []string{}, Keys: []string{}, Request: []string{},
		Snapshots: []string{}, Continuity: []string{"continuity/warded-0.7"}}

	for _, sub := range categories {
		if err := clean(filepath.Join(out, sub)); err != nil {
			return err
		}
	}
	for i, v := range cvs {
		id := fmt.Sprintf("%03d-%s", i+1, v.name)
		dir := filepath.Join(out, "canonical", id)
		desc := struct {
			ID            string  `json:"id"`
			Description   string  `json:"description"`
			Category      string  `json:"category"`
			ExpectedError *string `json:"expected_error"`
		}{ID: id, Description: v.desc, Category: v.category}
		if v.err != "" {
			desc.ExpectedError = ptr(v.err)
		}
		if err := writeFile(filepath.Join(dir, "input.json"), v.input); err != nil {
			return err
		}
		if v.err == "" {
			if err := writeFile(filepath.Join(dir, "output.json"), v.output); err != nil {
				return err
			}
		}
		if err := writeJSON(filepath.Join(dir, "vector.json"), desc); err != nil {
			return err
		}
		index.Canonical = append(index.Canonical, "canonical/"+id)
	}
	for i, v := range avs {
		id := fmt.Sprintf("%03d-%s", i+1, v.name)
		dir := filepath.Join(out, "agreement", id)
		inv := v.invariants
		if inv == nil {
			inv = []string{}
		}
		desc := struct {
			ID               string   `json:"id"`
			Description      string   `json:"description"`
			Category         string   `json:"category"`
			Invariants       []string `json:"invariants"`
			VerificationTime string   `json:"verification_time"`
			Fixture          string   `json:"fixture,omitempty"`
			historyDesc
			Expected *expected `json:"expected,omitempty"`
		}{id, v.desc, v.category, inv, v.at, v.fixture, v.history.desc(v.usageError), nil}
		if !v.usageError {
			desc.Expected = &v.exp
		}
		if err := writeFile(filepath.Join(dir, "bundle.json"), v.bundle); err != nil {
			return err
		}
		if err := v.history.write(dir); err != nil {
			return err
		}
		if err := writeJSON(filepath.Join(dir, "vector.json"), desc); err != nil {
			return err
		}
		index.Agreement = append(index.Agreement, "agreement/"+id)
	}
	for i, v := range nvs {
		id := fmt.Sprintf("%03d-%s", i+1, v.name)
		dir := filepath.Join(out, "negotiation", id)
		inv := v.invariants
		if inv == nil {
			inv = []string{}
		}
		desc := struct {
			ID               string   `json:"id"`
			Description      string   `json:"description"`
			Category         string   `json:"category"`
			Invariants       []string `json:"invariants"`
			VerificationTime string   `json:"verification_time"`
			Fixture          string   `json:"fixture,omitempty"`
			historyDesc
			Expected *negExpected `json:"expected,omitempty"`
		}{id, v.desc, v.category, inv, v.at, v.fixture, v.history.desc(v.usageError), nil}
		if !v.usageError {
			desc.Expected = &v.exp
		}
		if err := writeFile(filepath.Join(dir, "negotiation.json"), v.bundle); err != nil {
			return err
		}
		if err := v.history.write(dir); err != nil {
			return err
		}
		if err := writeJSON(filepath.Join(dir, "vector.json"), desc); err != nil {
			return err
		}
		index.Negotiation = append(index.Negotiation, "negotiation/"+id)
	}
	for i, v := range kvs {
		id := fmt.Sprintf("%03d-%s", i+1, v.name)
		dir := filepath.Join(out, "keys", id)
		inv := v.invariants
		if inv == nil {
			inv = []string{}
		}
		desc := struct {
			ID          string      `json:"id"`
			Description string      `json:"description"`
			Category    string      `json:"category"`
			Invariants  []string    `json:"invariants"`
			Expected    keyExpected `json:"expected"`
		}{id, v.desc, v.category, inv, v.exp}
		if err := writeFile(filepath.Join(dir, "key-event-log.json"), v.log); err != nil {
			return err
		}
		if err := writeJSON(filepath.Join(dir, "vector.json"), desc); err != nil {
			return err
		}
		index.Keys = append(index.Keys, "keys/"+id)
	}
	for i, v := range rvs {
		id := fmt.Sprintf("%03d-%s", i+1, v.name)
		dir := filepath.Join(out, "request", id)
		inv := v.invariants
		if inv == nil {
			inv = []string{}
		}
		desc := struct {
			ID               string   `json:"id"`
			Description      string   `json:"description"`
			Category         string   `json:"category"`
			Invariants       []string `json:"invariants"`
			VerificationTime string   `json:"verification_time"`
			historyDesc
			Expected *reqExpected `json:"expected,omitempty"`
		}{id, v.desc, v.category, inv, v.at, v.history.desc(v.usageError), nil}
		if !v.usageError {
			desc.Expected = &v.exp
		}
		if err := writeFile(filepath.Join(dir, "request-bundle.json"), v.bundle); err != nil {
			return err
		}
		if err := v.history.write(dir); err != nil {
			return err
		}
		if err := writeJSON(filepath.Join(dir, "vector.json"), desc); err != nil {
			return err
		}
		index.Request = append(index.Request, "request/"+id)
	}
	for i, v := range svs {
		id := fmt.Sprintf("%03d-%s", i+1, v.name)
		if err := v.write(filepath.Join(out, "snapshots", id), id); err != nil {
			return err
		}
		index.Snapshots = append(index.Snapshots, "snapshots/"+id)
	}
	if err := writeJSON(filepath.Join(out, "index.json"), index); err != nil {
		return err
	}
	// keys.json, in the order of testvectors/README.md: the M1–M4 names,
	// the servers of M5, the did:key names of M2b (alice-op-5 to
	// alice-op-16 last among them), then the witness keys of M6
	// (did:warded identifiers are not listed: they depend on an
	// inception, not on a name).
	names := append(append(append(append([]string{}, keyNames...), m5Names...), wardedKeyNames...), witnessNames...)
	var kb bytes.Buffer
	kb.WriteString("{\n")
	for i, name := range names {
		kb.WriteString("  " + strconv.Quote(name) + ": " + strconv.Quote(g.actors[name].did))
		if i < len(names)-1 {
			kb.WriteString(",")
		}
		kb.WriteString("\n")
	}
	kb.WriteString("}\n")
	return writeFile(filepath.Join(out, "keys.json"), kb.Bytes())
}

// clean removes NNN-* vector directories under dir (and nothing else).
func clean(dir string) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() && vectorDir.MatchString(e.Name()) {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// writeJSON writes an indented descriptor with a final newline, without
// HTML escaping.
func writeJSON(path string, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	return writeFile(path, buf.Bytes())
}

// pretty renders v with two-space indentation, members in insertion order
// (not canonical order), and a final newline. Bundles are stored this way
// on purpose: verifiers must not depend on the transport formatting.
func pretty(v canonical.Value) []byte {
	b := appendPretty(nil, v, "")
	return append(b, '\n')
}

func appendPretty(dst []byte, v canonical.Value, indent string) []byte {
	inner := indent + "  "
	switch v.Kind {
	case canonical.KindArray:
		if len(v.Elems) == 0 {
			return append(dst, "[]"...)
		}
		dst = append(dst, "[\n"...)
		for i, e := range v.Elems {
			dst = append(dst, inner...)
			dst = appendPretty(dst, e, inner)
			if i < len(v.Elems)-1 {
				dst = append(dst, ',')
			}
			dst = append(dst, '\n')
		}
		return append(append(dst, indent...), ']')
	case canonical.KindObject:
		if len(v.Members) == 0 {
			return append(dst, "{}"...)
		}
		dst = append(dst, "{\n"...)
		for i, m := range v.Members {
			dst = append(dst, inner...)
			dst = canonical.AppendString(dst, m.Name)
			dst = append(dst, ": "...)
			dst = appendPretty(dst, m.Value, inner)
			if i < len(v.Members)-1 {
				dst = append(dst, ',')
			}
			dst = append(dst, '\n')
		}
		return append(append(dst, indent...), '}')
	default:
		return append(dst, canonical.Encode(v)...)
	}
}
