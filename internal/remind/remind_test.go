package remind

import (
	"path/filepath"
	"testing"
	"time"

	"xiaoguanjia/internal/store"
)

type fakeSender struct{ sent []string }

func (f *fakeSender) Send(title, body string) ([]string, error) {
	f.sent = append(f.sent, title)
	return []string{"测试"}, nil
}

func TestParseOffsets(t *testing.T) {
	got := ParseOffsets("1, 7,3")
	if len(got) != 3 || got[0] != 7*86400 || got[1] != 3*86400 || got[2] != 86400 {
		t.Fatalf("legacy days: %v", got)
	}
	got = ParseOffsets("2d3h30m15s,12h,0s,45m")
	want := []int64{2*86400 + 3*3600 + 30*60 + 15, 12 * 3600, 45 * 60, 0}
	if len(got) != len(want) {
		t.Fatalf("mixed: %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("mixed[%d]: got %d want %d (%v)", i, got[i], want[i], got)
		}
	}
	got = ParseOffsets("")
	if len(got) != 3 || got[0] != 7*86400 {
		t.Fatalf("default: %v", got)
	}
	if tok := FormatOffsetToken(7 * 86400); tok != "7" {
		t.Fatalf("whole-day token: %q", tok)
	}
	if tok := FormatOffsetToken(2*86400 + 3*3600 + 30*60); tok != "2d3h30m" {
		t.Fatalf("mixed token: %q", tok)
	}
	if tok := FormatOffsetToken(0); tok != "0" {
		t.Fatalf("zero token: %q", tok)
	}
	if lbl := FormatOffsetLabel(2*86400 + 3*3600 + 30*60 + 5); lbl != "提前 2天3时30分5秒" {
		t.Fatalf("label: %q", lbl)
	}
	if lbl := FormatOffsetLabel(0); lbl != "到期当天" {
		t.Fatalf("zero label: %q", lbl)
	}
}

func TestDaysLeft(t *testing.T) {
	now := time.Date(2026, 12, 2, 15, 0, 0, 0, time.Local)
	expiry := time.Date(2026, 12, 5, 0, 0, 0, 0, time.Local)
	if d := DaysLeft(expiry, now); d != 3 {
		t.Fatalf("days left: %d", d)
	}
	if d := DaysLeft(now, now); d != 0 {
		t.Fatalf("same day: %d", d)
	}
}

func TestCheckFiresAndDedupes(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.Local)
	expiry := now.AddDate(0, 0, 3) // 3 days left
	if _, err := st.AddSub(store.Subscription{Name: "会员", ExpiryDate: expiry, RemindDays: "7,3,1"}); err != nil {
		t.Fatal(err)
	}

	fs := &fakeSender{}
	lines := Check(st, fs, now)
	if len(lines) != 1 || len(fs.sent) != 1 {
		t.Fatalf("first check should send once: lines=%v sent=%v", lines, fs.sent)
	}
	// Second check at same time: deduped.
	lines = Check(st, fs, now)
	if len(lines) != 0 || len(fs.sent) != 1 {
		t.Fatalf("second check should not resend: lines=%v sent=%v", lines, fs.sent)
	}
	// One day before expiry: threshold 1 fires.
	lines = Check(st, fs, now.AddDate(0, 0, 2))
	if len(lines) != 1 || len(fs.sent) != 2 {
		t.Fatalf("day-before check should send: lines=%v sent=%v", lines, fs.sent)
	}
	// After expiry: expired notice fires once.
	lines = Check(st, fs, now.AddDate(0, 0, 5))
	if len(lines) != 1 || len(fs.sent) != 3 {
		t.Fatalf("expired check should send: lines=%v sent=%v", lines, fs.sent)
	}
	lines = Check(st, fs, now.AddDate(0, 0, 6))
	if len(lines) != 0 {
		t.Fatalf("expired notice should fire only once: %v", lines)
	}
}

func TestCheckSubDayPrecision(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	expiry := time.Date(2026, 12, 5, 0, 0, 0, 0, time.Local)
	if _, err := st.AddSub(store.Subscription{Name: "服务器", ExpiryDate: expiry, RemindDays: "12h,30m"}); err != nil {
		t.Fatal(err)
	}
	fs := &fakeSender{}
	// 13h before the expiry moment: nothing due yet.
	if lines := Check(st, fs, expiry.Add(-13*time.Hour)); len(lines) != 0 {
		t.Fatalf("13h before should not fire: %v", lines)
	}
	// 11h before: the 12h offset fires.
	if lines := Check(st, fs, expiry.Add(-11*time.Hour)); len(lines) != 1 {
		t.Fatalf("11h before should fire once: %v", lines)
	}
	// 29m before: the 30m offset fires.
	if lines := Check(st, fs, expiry.Add(-29*time.Minute)); len(lines) != 1 {
		t.Fatalf("29m before should fire once: %v", lines)
	}
	// Deduped afterwards.
	if lines := Check(st, fs, expiry.Add(-10*time.Minute)); len(lines) != 0 {
		t.Fatalf("should be deduped: %v", lines)
	}
}

func TestAbsoluteReminder(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	expiry := time.Date(2026, 12, 20, 0, 0, 0, 0, time.Local)
	if _, err := st.AddSub(store.Subscription{Name: "域名", ExpiryDate: expiry, RemindDays: "7,@2026-12-10T09:30:00,@2026-12-21T08:00:00"}); err != nil {
		t.Fatal(err)
	}
	fs := &fakeSender{}
	// Before the absolute time: nothing (7d offset not reached either).
	if lines := Check(st, fs, time.Date(2026, 12, 10, 9, 29, 0, 0, time.Local)); len(lines) != 0 {
		t.Fatalf("before absolute time should not fire: %v", lines)
	}
	// At the absolute time: fires.
	if lines := Check(st, fs, time.Date(2026, 12, 10, 9, 30, 0, 0, time.Local)); len(lines) != 1 {
		t.Fatalf("at absolute time should fire: %v", lines)
	}
	// Deduped.
	if lines := Check(st, fs, time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local)); len(lines) != 0 {
		t.Fatalf("absolute should dedupe: %v", lines)
	}
	// Absolute reminder after expiry still fires (plus the expired notice).
	lines := Check(st, fs, time.Date(2026, 12, 21, 8, 0, 0, 0, time.Local))
	if len(lines) != 2 {
		t.Fatalf("post-expiry absolute + expired notice should fire: %v", lines)
	}
}

func TestLegacyLogRowSuppressesResend(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.Local)
	expiry := now.AddDate(0, 0, 6)
	id, err := st.AddSub(store.Subscription{Name: "域名", ExpiryDate: expiry, RemindDays: "7,3"})
	if err != nil {
		t.Fatal(err)
	}
	_ = id
	subs, _ := st.ListSubs()
	// Simulate a pre-upgrade log row: threshold stored as days (7).
	if err := st.LogReminder(subs[0].UUID, expiry.Format("2006-01-02"), 7, "邮件"); err != nil {
		t.Fatal(err)
	}
	fs := &fakeSender{}
	if lines := Check(st, fs, now); len(lines) != 0 {
		t.Fatalf("legacy 7-day log row should suppress resend: %v", lines)
	}
}
