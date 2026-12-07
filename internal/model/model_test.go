package model

import (
	"testing"
	"time"
)

func TestNextExpiry(t *testing.T) {
	today := time.Date(2026, 12, 3, 10, 0, 0, 0, time.Local)
	cases := []struct {
		expiry string
		period int
		want   string
	}{
		{"2027-04-03", 12, "2028-04-03"},
		{"2027-01-31", 1, "2027-02-28"},
		{"2025-01-15", 12, "2027-01-15"},
		{"2026-12-03", 12, "2027-12-03"},
		{"2027-08-08", 0, "2028-08-08"},
	}
	for _, c := range cases {
		exp, _ := time.Parse("2006-01-02", c.expiry)
		got := NextExpiry(exp, c.period, today).Format("2006-01-02")
		if got != c.want {
			t.Errorf("NextExpiry(%s,%d) = %s, want %s", c.expiry, c.period, got, c.want)
		}
	}
}
