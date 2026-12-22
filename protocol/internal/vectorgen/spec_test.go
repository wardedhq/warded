// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// specSection returns the text of a file of spec/ from the first line that
// starts with heading, that line left out, to the next heading of the same
// level or above.
func specSection(t *testing.T, file, heading string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", filepath.FromSlash(file)))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut("\n"+string(raw), "\n"+heading)
	if !ok {
		t.Fatalf("%s has no heading %q", file, heading)
	}
	_, rest, _ = strings.Cut(rest, "\n")
	level, _, _ := strings.Cut(heading, " ")
	for n := len(level); n > 0; n-- {
		rest, _, _ = strings.Cut(rest, "\n"+strings.Repeat("#", n)+" ")
	}
	return rest
}

// oneLine writes every run of white space as one space: the texts are
// wrapped.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// TestImportCodes checks that RFC-0002 §11 (Keeping key history, item 3)
// says what a verifier does with a key event log for every code that §8.2
// gives to SnapshotKeyEvents by name. "Any other code" drops the log, which
// is right only for the INVALID codes of §8, those of a defective log: an
// element of a later format may declare a key compromised (K1, K4), and a
// defective base says nothing about the log (N0).
func TestImportCodes(t *testing.T) {
	item := regexp.MustCompile(`3\. Otherwise keep the old key snapshot.*? Any other code`).
		FindString(oneLine(specSection(t, "RFC-0002-identity.md", "## 11. ")))
	if item == "" {
		t.Fatal("RFC-0002 §11, Keeping key history has no item 3 with a rule for any other code")
	}
	code, n := regexp.MustCompile("`E_[A-Z_]+`"), 0
	for _, line := range strings.Split(specSection(t, "RFC-0002-identity.md", "### 8.2 "), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 5 || !strings.Contains(cells[2], "SnapshotKeyEvents") {
			continue
		}
		for _, c := range code.FindAllString(cells[1], -1) {
			n++
			if !strings.Contains(item, c) {
				t.Errorf("RFC-0002 §11, Keeping key history, item 3 does not name %s", c)
			}
		}
	}
	if n < 7 {
		t.Errorf("%d codes of SnapshotKeyEvents in the table of RFC-0002 §8.2, want at least 7", n)
	}
}

// TestClarificationCounts checks that the tables of spec/README.md announce
// every clarification of each ADR.
func TestClarificationCounts(t *testing.T) {
	rows := regexp.MustCompile(`\]\((adr/[^)]+)\) \|.* clarifications 1–([0-9]+)`).
		FindAllStringSubmatch(specSection(t, "README.md", "# "), -1)
	if len(rows) < 3 {
		t.Fatalf("%d rows of spec/README.md count clarifications, want at least 3", len(rows))
	}
	item := regexp.MustCompile(`(?m)^([0-9]+)\. `)
	for _, row := range rows {
		items := item.FindAllStringSubmatch(specSection(t, row[1], "## Clarifications"), -1)
		if len(items) == 0 || items[len(items)-1][1] != row[2] {
			t.Errorf("spec/README.md announces clarifications 1–%s of %s, which has %d", row[2], row[1], len(items))
		}
	}
}

// TestCorrectedStatements checks statements of the specification that
// promised more than the rules give, or left a case out, until the review of
// warded/0.8 corrected them. Vectors show what the rules do; these are the
// texts that a reader relies on. Changing one means changing it here too.
func TestCorrectedStatements(t *testing.T) {
	for _, c := range []struct{ file, heading, want string }{
		// The inner run of an earlier-labelled candidate has two outcomes
		// (negotiation/cont-proposed-f1-relabelled-bundle shows the second).
		{"RFC-0005-negotiation.md", "## 17. ",
			"Their own inner run halts at B1, or fails at A1 if their bundle is labelled `\"warded/0.8\"` (§10.1), so they are never ACCEPTED or UNATTRIBUTED"},

		// Freshness is about the key events of the run, not of the bundle.
		{"adr/ADR-0012-witness-checkpoints.md", "## Explicit statements",
			"for key events that the run has: from the bundle or, since ADR-0013, from the key history that the verifier supplies."},
		{"README.md", "### Witness checkpoints",
			"for key events that the bundle, or the key history that the verifier supplies, holds."},

		// A fork at or below the adoption of witnesses takes the keys before
		// it out of their reach, whatever the verifier holds
		// (agreement/witness-adoption-forked and the vectors next to it).
		{"RFC-0002-identity.md", "### 5.11 ",
			"so a forked identity goes stale within `max_age` (§7.6, Forks, which also gives the exception)."},
		{"RFC-0002-identity.md", "### 7.6 ",
			"The exception is a fork at or below the rotation that adopted witnesses: the last event before the fork designates none, so `X` is unwitnessed (KF1), even in a run that has the adopting rotation."},
		{"RFC-0002-identity.md", "### 9.3 ",
			"no presenter can take it back to an earlier state of an identity, witnessed or not, by leaving key events out."},
		{"RFC-0002-identity.md", "### 9.3 ", "A **fork** is another matter: it is added, not left out."},
		{"RFC-0002-identity.md", "### 9.3 ", "- **a fork at or below an adoption.** "},
		{"RFC-0002-identity.md", "### 9.7 ", "impossible by leaving key events out, possible with a fork from that state (§9.3)"},
		{"RFC-0002-identity.md", "## 10. ", "hiding a later declaration that one of them is compromised is then unbounded again (§9.3)."},
		{"RFC-0002-identity.md", "## 11. ", "Then destroy the rotation keys that every state before the adoption committed:"},
		{"RFC-0003-delegation-and-revocation.md", "# ", "but not for the log before an adoption of witnesses, nor under a fork at or below it."},
		{"RFC-0004-agreements.md", "## 13. ", "withholds the adoption of witnesses, or adds a fork at or below it, reports `\"unchecked\"`, never `\"fresh\"`"},
		{"RFC-0007-resource-requests.md", "## 13. ", "and that the run has no fork at or below that event, which m rotation keys of an older state can sign."},
		{"adr/ADR-0012-witness-checkpoints.md", "# ", "A fork at or below the adoption, signed by m rotation keys of an older state, has the same effect on a verifier that holds the adopting rotation"},
		{"adr/ADR-0013-key-snapshots-and-supplied-key-history.md", "# ", "nobody can take it back to an older state of an identity, witnessed or not, by leaving key events out"},
	} {
		if !strings.Contains(oneLine(specSection(t, c.file, c.heading)), c.want) {
			t.Errorf("%s, %s does not say: %s", c.file, strings.TrimSpace(c.heading), c.want)
		}
	}
}
