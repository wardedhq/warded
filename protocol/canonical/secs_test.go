// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package canonical

import (
	"fmt"
	"testing"
	"time"
)

// TestSecsExamples checks the examples and bounds of RFC-0006 §4.2.
func TestSecsExamples(t *testing.T) {
	for _, tc := range []struct {
		ts   string
		want int64
	}{
		{"0001-01-01T00:00:00Z", 0},
		{"0001-01-01T00:01:00Z", 60},
		{"0001-01-02T00:00:00Z", 86400},
		{"0001-03-01T00:00:00Z", 59 * 86400},
		{"1970-01-01T00:00:00Z", 62135596800},
		{"9999-12-31T23:59:59Z", 315537897599},
	} {
		if got := Secs(tc.ts); got != tc.want {
			t.Errorf("Secs(%s) = %d, want %d", tc.ts, got, tc.want)
		}
	}
	diff := func(a, b string) int64 { return Secs(b) - Secs(a) }
	if d := diff("2000-02-28T00:00:00Z", "2000-03-01T00:00:00Z"); d != 172800 {
		t.Errorf("2000 leap: %d", d)
	}
	if d := diff("2100-02-28T00:00:00Z", "2100-03-01T00:00:00Z"); d != 86400 {
		t.Errorf("2100 not leap: %d", d)
	}
	if d := diff("2028-02-29T00:00:00Z", "2028-03-01T00:00:00Z"); d != 86400 {
		t.Errorf("2028 leap day: %d", d)
	}
	if d := diff("2025-12-08T12:00:00Z", "2026-12-08T12:00:00Z"); d != 31536000 {
		t.Errorf("one common year: %d", d)
	}
}

// TestSecsAgainstTimePackage cross-checks Secs with the standard library
// (test only: the implementation itself uses no date library) on the
// first day of every month of selected years and on random-looking
// instants.
func TestSecsAgainstTimePackage(t *testing.T) {
	check := func(tm time.Time) {
		ts := tm.Format("2006-01-02T15:04:05Z")
		// Seconds since the start of the year (time.Duration overflows
		// beyond 292 years, so whole years are counted separately).
		inYear := int64(tm.Sub(time.Date(tm.Year(), 1, 1, 0, 0, 0, 0, time.UTC)) / time.Second)
		y := int64(tm.Year() - 1)
		wantSecs := (365*y+y/4-y/100+y/400)*86400 + inYear
		if got := Secs(ts); got != wantSecs {
			t.Errorf("Secs(%s) = %d, want %d", ts, got, wantSecs)
		}
	}
	for _, year := range []int{1, 2, 3, 4, 99, 100, 101, 399, 400, 401, 1900, 1970, 2000, 2024, 2026, 2028, 2100, 2400, 9999} {
		for m := 1; m <= 12; m++ {
			check(time.Date(year, time.Month(m), 1, 0, 0, 0, 0, time.UTC))
			check(time.Date(year, time.Month(m), 28, 23, 59, 59, 0, time.UTC))
		}
		check(time.Date(year, 12, 31, 23, 59, 59, 0, time.UTC))
	}
}

// TestSecsMonotonic checks that secs order equals string order on a walk
// across month and year boundaries.
func TestSecsMonotonic(t *testing.T) {
	prev, prevS := "", int64(-1)
	for y := 1999; y <= 2001; y++ {
		for m := 1; m <= 12; m++ {
			for d := 1; d <= daysIn(y, m); d++ {
				ts := fmt.Sprintf("%04d-%02d-%02dT23:59:59Z", y, m, d)
				s := Secs(ts)
				if prev != "" && (s <= prevS) != (ts <= prev) {
					t.Fatalf("order differs at %s", ts)
				}
				if prev != "" && s-prevS != 86400 {
					t.Fatalf("%s - %s = %d", ts, prev, s-prevS)
				}
				prev, prevS = ts, s
			}
		}
	}
}

func TestSecsPanicsOnInvalid(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	Secs("2026-02-29T00:00:00Z")
}
