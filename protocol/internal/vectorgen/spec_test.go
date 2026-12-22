// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"encoding/json"
	"fmt"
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

		// A fork from a state without witnesses takes the keys before it out
		// of the reach of witnesses adopted later, whatever the verifier
		// holds (agreement/witness-adoption-forked and the vectors next to
		// it). The state that the fork starts from decides, not where the
		// fork lies relative to an adoption (keylog,
		// TestForkBelowReadoption).
		{"RFC-0002-identity.md", "### 5.11 ",
			"so a forked identity goes stale within `max_age` (§7.6, Forks, which also gives the exception)."},
		{"RFC-0002-identity.md", "### 7.6 ",
			"The exception is a fork from a state that designates no witnesses, for example one before the rotation by which an identity with a plain inception adopted them: the last event before the fork then designates none, so `X` is unwitnessed (KF1), even in a run that has the adopting rotation."},
		{"RFC-0002-identity.md", "### 7.6 ",
			"Under a fork from a witnessed state, the witnesses of that state gate the key, even if a later rotation dropped witnesses and another adopted them again."},
		{"RFC-0002-identity.md", "### 9.3 ",
			"no presenter can take it back to an earlier state of an identity, witnessed or not, by leaving key events out."},
		{"RFC-0002-identity.md", "### 9.3 ", "A **fork** is another matter: it is added, not left out."},
		{"RFC-0002-identity.md", "### 9.3 ", "- **a fork from a state without witnesses.** "},
		{"RFC-0002-identity.md", "### 9.7 ", "impossible by leaving key events out, possible with a fork from that state (§9.3)"},
		{"RFC-0002-identity.md", "## 10. ", "hiding a later declaration that one of them is compromised is then unbounded again (§9.3)."},
		{"RFC-0002-identity.md", "## 11. ", "Then destroy the rotation keys that every state before the adoption committed:"},
		{"RFC-0003-delegation-and-revocation.md", "# ", "but not for the log before an adoption of witnesses, nor under a fork from a state without witnesses."},
		{"RFC-0004-agreements.md", "## 13. ", "stops its chain at a state without witnesses, or adds a fork from one, reports `\"unchecked\"`, never `\"fresh\"`"},
		{"RFC-0007-resource-requests.md", "## 13. ", "and that the run has no fork from a state without witnesses, which m rotation keys of that state can sign."},
		{"adr/ADR-0012-witness-checkpoints.md", "# ", "A fork from a state without witnesses, signed by m rotation keys of that state, has the same effect on a verifier that holds the adopting rotation"},
		{"adr/ADR-0012-witness-checkpoints.md", "# ", "so the identity goes stale, unless the fork is from a state without witnesses (R4)."},
		{"adr/ADR-0012-witness-checkpoints.md", "## Clarifications", "If that event designates none, for example because the fork is from a plain inception, the identity is unwitnessed (KF1)"},
		{"adr/ADR-0013-key-snapshots-and-supplied-key-history.md", "# ", "nobody can take it back to an older state of an identity, witnessed or not, by leaving key events out"},

		// That limit is decided, not open (maintainer, 2026-12-22).
		{"RFC-0002-identity.md", "### 9.3 ", "This is a decided limit of `warded/0.8`, not an open point: no rule gates these keys (ADR-0012, clarification 9);"},
		{"adr/ADR-0012-witness-checkpoints.md", "## Clarifications", "The maintainer decided on 2026-12-22 that this stays a documented limit of `warded/0.8`"},

		// A bound request has two lists of key snapshots, one for each run
		// (request/271 to 275; maintainer, 2026-12-22).
		{"RFC-0007-resource-requests.md", "### 9.2 ", "has exactly the keys `verdict`, `error`, `version_id`, `window` and `key_snapshots`, copied from the embedded result `r`; if QA ended at its step 1 (no embedded bundle), all five are `null`."},
		{"RFC-0007-resource-requests.md", "### 9.2 ", "Neither list is derived from the other or merged with it:"},
		{"RFC-0002-identity.md", "### 7.5 ", "Each list is that of one run:"},
	} {
		if !strings.Contains(oneLine(specSection(t, c.file, c.heading)), c.want) {
			t.Errorf("%s, %s does not say: %s", c.file, strings.TrimSpace(c.heading), c.want)
		}
	}
}

// TestForkConditionIsTheParentState checks that no text of spec/ says that a
// fork at or below an adoption of witnesses leaves the identity unwitnessed.
// That is false for an identity that dropped its witnesses and adopted some
// again: under a fork from its witnessed inception it stays witnessed.
func TestForkConditionIsTheParentState(t *testing.T) {
	var files []string
	for _, pattern := range []string{"*.md", "adr/*.md"} {
		m, err := filepath.Glob(filepath.Join("..", "..", "..", "spec", filepath.FromSlash(pattern)))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) < 15 {
		t.Fatalf("%d files in spec/, want at least 15", len(files))
	}
	positional := regexp.MustCompile(`(?i)\bfork(ed|s)? (is |are )?(at or below .{0,40}|below .{0,40}adopt)`)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range positional.FindAllString(oneLine(string(raw)), -1) {
			t.Errorf("%s: %q: the state that the fork starts from decides", filepath.Base(f), s)
		}
	}
}

// TestKeysAcrossVersions checks what testvectors/README.md says of the keys/
// vectors that M6 adds ("keys/ outputs are monotone across protocol
// versions"): how many hold a witnessed key event, which earlier versions
// note E_UNSUPPORTED_KEY_EVENT, and by name those that hold none and those
// that warded/0.8 still notes.
func TestKeysAcrossVersions(t *testing.T) {
	root := filepath.Join("..", "..", "..", "testvectors")
	raw, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(raw), "**`keys/` outputs are monotone across protocol versions**")
	text, _, _ = strings.Cut(text, "\n\n")
	text = oneLine(text)
	dirs, err := filepath.Glob(filepath.Join(root, "keys", "[0-9]*"))
	if err != nil {
		t.Fatal(err)
	}
	added, witnessed := 0, 0
	for _, dir := range dirs {
		id := filepath.Base(dir)
		if id < "118" {
			continue
		}
		added++
		log, err := os.ReadFile(filepath.Join(dir, "key-event-log.json"))
		if err != nil {
			t.Fatal(err)
		}
		vector, err := os.ReadFile(filepath.Join(dir, "vector.json"))
		if err != nil {
			t.Fatal(err)
		}
		holds := strings.Contains(string(log), `"warded.key-event.witnessed"`)
		if holds {
			witnessed++
		}
		noted := strings.Contains(string(vector), `"error": "E_UNSUPPORTED_KEY_EVENT"`)
		if exception := !holds || noted; exception != strings.Contains(text, "`"+id+"`") {
			t.Errorf("keys/%s: holds a witnessed key event: %t, noted by warded/0.8: %t; named as an exception: %t", id, holds, noted, !exception)
		}
	}
	if want := fmt.Sprintf("Of the %d vectors that M6 adds, %d hold key events of the witnessed type", added, witnessed); !strings.Contains(text, want) {
		t.Errorf("testvectors/README.md does not say: %s", want)
	}
}

// TestVectorCounts checks the numbers of vectors that the READMEs and the
// site state against testvectors/index.json. The site's text for the vectors
// node is looked up in i18n-fr.js by the exact English string, so the key and
// its translation must change with page.js.
func TestVectorCounts(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	read := func(file string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			t.Fatal(err)
		}
		return oneLine(string(raw))
	}
	var index struct {
		Canonical, Agreement, Negotiation, Keys, Request, Snapshots []string
	}
	if err := json.Unmarshal([]byte(read("testvectors/index.json")), &index); err != nil {
		t.Fatal(err)
	}
	c, a, n := len(index.Canonical), len(index.Agreement), len(index.Negotiation)
	k, r, s := len(index.Keys), len(index.Request), len(index.Snapshots)
	total := c + a + n + k + r + s
	english := fmt.Sprintf("%d positive, negative and adversarial cases. CI fails", total)
	for _, want := range []struct{ file, text string }{
		{"testvectors/README.md", fmt.Sprintf("%d `canonical/`, %d `agreement/`, %d `negotiation/`, %d `keys/`, %d `request/` and %d `snapshots/` vectors", c, a, n, k, r, s)},
		{"README.md", fmt.Sprintf("([`testvectors/`](testvectors/)): %d ", total)},
		{"README.md", fmt.Sprintf("%d negotiation and declared conflicts; %d key event logs; %d resource requests; %d key snapshots)", n, k, r, s)},
		{"README.md", fmt.Sprintf("(%d canonicalization; %d agreement,", c, a)},
		{"protocol/README.md", fmt.Sprintf("(%d canonical, %d agreement, %d negotiation, %d keys, %d request, %d snapshots)", c, a, n, k, r, s)},
		{"site/index.html", fmt.Sprintf("<dd>%d shared, all agree</dd>", total)},
		{"site/index.html", fmt.Sprintf("<b>%d</b><span>shared test vectors", total)},
		{"site/index.html", fmt.Sprintf("</i>%d test vectors</button>", total)},
		{"site/fr/index.html", fmt.Sprintf("<dd>%d partagés, tous d'accord</dd>", total)},
		{"site/fr/index.html", fmt.Sprintf("<b>%d</b><span>vecteurs de test partagés", total)},
		{"site/fr/index.html", fmt.Sprintf("</i>%d vecteurs de test</button>", total)},
		{"site/assets/page.js", `"` + english},
		{"site/assets/i18n-fr.js", `"` + english},
		{"site/assets/i18n-fr.js", fmt.Sprintf(`"%d cas positifs, négatifs et adverses.`, total)},
	} {
		if !strings.Contains(read(want.file), want.text) {
			t.Errorf("%s does not say: %s", want.file, want.text)
		}
	}
}
