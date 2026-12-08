// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package canonical

// IsTimestamp reports whether s is a valid RFC-0006 §4.1 timestamp:
// exactly YYYY-MM-DDTHH:MM:SSZ, year 0001-9999, a valid proleptic
// Gregorian date, hour 00-23, minute 00-59, second 00-59.
func IsTimestamp(s string) bool {
	if len(s) != 20 {
		return false
	}
	for i := 0; i < 20; i++ {
		c := s[i]
		switch i {
		case 4, 7:
			if c != '-' {
				return false
			}
		case 10:
			if c != 'T' {
				return false
			}
		case 13, 16:
			if c != ':' {
				return false
			}
		case 19:
			if c != 'Z' {
				return false
			}
		default:
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	num := func(a, b int) int {
		n := 0
		for i := a; i < b; i++ {
			n = n*10 + int(s[i]-'0')
		}
		return n
	}
	year, month, day := num(0, 4), num(5, 7), num(8, 10)
	hour, minute, second := num(11, 13), num(14, 16), num(17, 19)
	if year < 1 || month < 1 || month > 12 || day < 1 {
		return false
	}
	if day > daysIn(year, month) {
		return false
	}
	return hour <= 23 && minute <= 59 && second <= 59
}

func daysIn(year, month int) int {
	switch month {
	case 4, 6, 9, 11:
		return 30
	case 2:
		if (year%4 == 0 && year%100 != 0) || year%400 == 0 {
			return 29
		}
		return 28
	}
	return 31
}

// IsHashRef reports whether s matches ^sha256:[0-9a-f]{64}$ (RFC-0006 §4.1).
func IsHashRef(s string) bool {
	const prefix = "sha256:"
	if len(s) != len(prefix)+64 || s[:len(prefix)] != prefix {
		return false
	}
	for i := len(prefix); i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// cumDays[m-1] is the number of days in a common year before month m
// (RFC-0006 §4.2 CUM).
var cumDays = [12]int64{0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334}

// Secs returns secs(t) of RFC-0006 §4.2: the number of seconds from
// 0001-01-01T00:00:00Z to t in the proleptic Gregorian calendar, without
// leap seconds, computed with integer arithmetic only. t MUST be a valid
// timestamp (IsTimestamp); Secs panics otherwise, so that a caller cannot
// silently compute with an unchecked value.
func Secs(t string) int64 {
	if !IsTimestamp(t) {
		panic("canonical: Secs of an invalid timestamp")
	}
	num := func(a, b int) int64 {
		var n int64
		for i := a; i < b; i++ {
			n = n*10 + int64(t[i]-'0')
		}
		return n
	}
	Y, M, D := num(0, 4), num(5, 7), num(8, 10)
	h, mi, s := num(11, 13), num(14, 16), num(17, 19)
	y := Y - 1
	days := 365*y + y/4 - y/100 + y/400 + cumDays[M-1] + (D - 1)
	if M > 2 && ((Y%4 == 0 && Y%100 != 0) || Y%400 == 0) {
		days++
	}
	return days*86400 + h*3600 + mi*60 + s
}
