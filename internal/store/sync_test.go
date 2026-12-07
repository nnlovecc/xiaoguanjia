package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	"xiaoguanjia/internal/model"
)

func TestSyncMergeLWW(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetDeviceID("desktop")

	id, err := st.AddMemo("本地标题", "本地内容")
	if err != nil {
		t.Fatal(err)
	}
	dirty, _ := st.DirtyMemos()
	if len(dirty) != 1 {
		t.Fatalf("dirty = %d, want 1", len(dirty))
	}
	uuid := dirty[0].UUID

	// Server echoes the same version back -> becomes clean.
	changed, err := st.ApplyMemoSync(dirty)
	if err != nil || changed {
		t.Fatalf("echo apply: changed=%v err=%v", changed, err)
	}
	dirty, _ = st.DirtyMemos()
	if len(dirty) != 0 {
		t.Fatalf("after echo dirty = %d, want 0", len(dirty))
	}

	// Newer server edit wins.
	newer := model.MemoSync{UUID: uuid, Title: "网页改的", Content: "网页内容",
		CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2999-01-01T00:00:00Z", DeviceID: "web"}
	changed, err = st.ApplyMemoSync([]model.MemoSync{newer})
	if err != nil || !changed {
		t.Fatalf("newer apply: changed=%v err=%v", changed, err)
	}
	memos, _ := st.ListMemos()
	if len(memos) != 1 || memos[0].Title != "网页改的" {
		t.Fatalf("after newer: %+v", memos)
	}

	// Older server edit loses against a fresh local edit.
	if err := st.UpdateMemo(id, "本地又改了", "x"); err != nil {
		t.Fatal(err)
	}
	older := model.MemoSync{UUID: uuid, Title: "旧的", Content: "旧",
		CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2020-01-01T00:00:00Z", DeviceID: "web"}
	changed, err = st.ApplyMemoSync([]model.MemoSync{older})
	if err != nil || changed {
		t.Fatalf("older apply: changed=%v err=%v", changed, err)
	}
	memos, _ = st.ListMemos()
	if memos[0].Title != "本地又改了" {
		t.Fatalf("local newer should win: %+v", memos[0])
	}

	// Tombstone from server deletes locally.
	tomb := model.MemoSync{UUID: uuid, Title: "本地又改了", Content: "x",
		CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2999-06-01T00:00:00Z", Deleted: true, DeviceID: "web"}
	if _, err := st.ApplyMemoSync([]model.MemoSync{tomb}); err != nil {
		t.Fatal(err)
	}
	memos, _ = st.ListMemos()
	if len(memos) != 0 {
		t.Fatalf("tombstone should hide memo: %+v", memos)
	}

	// Reminder log dedupe by uuid.
	if err := st.LogReminder("sub-uuid-1", "2027-01-31", 3, "邮件"); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyReminderLog([]model.ReminderLogSync{{SubUUID: "sub-uuid-1", ExpiryDate: "2027-01-31", Threshold: 3, SentAt: "2026-01-01T00:00:00Z", Channel: "微信"}}); err != nil {
		t.Fatal(err)
	}
	sent, _ := st.ReminderSent("sub-uuid-1", "2027-01-31", 3)
	if !sent {
		t.Fatal("reminder should be sent")
	}
	logs, maxID, _ := st.ListReminderLogSince(0)
	if len(logs) != 1 || maxID == 0 {
		t.Fatalf("log since: %d rows maxID=%d", len(logs), maxID)
	}
}

// Existing databases created before categories existed must migrate:
// old rows default to the website category.
func TestCategoryMigrationDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE vault_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, site_name TEXT, url TEXT, username TEXT, password_enc TEXT, notes TEXT, created_at TEXT, updated_at TEXT)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO vault_entries(site_name, url, username, password_enc, notes, created_at, updated_at) VALUES('OldSite', 'old.example.com', 'u', 'enc', '', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := st.ListVault()
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].Category != "website" {
		t.Fatalf("migrated creds: %+v", creds)
	}
	if creds[0].Extra != "" || creds[0].CvvEnc != "" {
		t.Fatalf("migrated extra/cvv should be empty: %+v", creds[0])
	}
	// Card fields roundtrip.
	cardExtra := `{"cardType":"credit","brand":"Visa","expMonth":"01","expYear":"2030","last4":"4242"}`
	if _, err := st.AddVault(VaultEntry{SiteName: "招商银行", Category: "bank", Extra: cardExtra, CvvEnc: "cvv-enc"}); err != nil {
		t.Fatal(err)
	}
	creds, _ = st.ListVault()
	found := false
	for _, c := range creds {
		if c.SiteName == "招商银行" {
			found = true
			if c.Extra != cardExtra || c.CvvEnc != "cvv-enc" {
				t.Fatalf("card fields: %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("card cred missing: %+v", creds)
	}
	// New entries keep their category; unknown values normalize.
	if _, err := st.AddVault(VaultEntry{SiteName: "Bank", Category: "bank"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddVault(VaultEntry{SiteName: "Weird", Category: "bogus"}); err != nil {
		t.Fatal(err)
	}
	creds, _ = st.ListVault()
	byName := map[string]string{}
	for _, c := range creds {
		byName[c.SiteName] = c.Category
	}
	if byName["Bank"] != "bank" || byName["Weird"] != "website" {
		t.Fatalf("categories: %v", byName)
	}
}
