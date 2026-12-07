package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestStoreCRUD(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// memos
	id, err := st.AddMemo("标题", "内容")
	if err != nil {
		t.Fatal(err)
	}
	memos, err := st.ListMemos()
	if err != nil || len(memos) != 1 || memos[0].Title != "标题" {
		t.Fatalf("list memos: %+v err=%v", memos, err)
	}
	if err := st.UpdateMemo(id, "新标题", "新内容"); err != nil {
		t.Fatal(err)
	}
	memos, _ = st.ListMemos()
	if memos[0].Title != "新标题" {
		t.Fatalf("update memo failed: %+v", memos[0])
	}
	if err := st.DeleteMemo(id); err != nil {
		t.Fatal(err)
	}
	memos, _ = st.ListMemos()
	if len(memos) != 0 {
		t.Fatalf("delete memo failed: %d left", len(memos))
	}

	// vault
	vid, err := st.AddVault(VaultEntry{SiteName: "示例站", URL: "https://example.com", Username: "user1", PasswordEnc: "enc"})
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := st.ListVault()
	if len(entries) != 1 || entries[0].ID != vid {
		t.Fatalf("list vault: %+v", entries)
	}
	if err := st.DeleteVault(vid); err != nil {
		t.Fatal(err)
	}

	// subscriptions + reminder log
	expiry := time.Date(2027, 1, 31, 0, 0, 0, 0, time.Local)
	_, err = st.AddSub(Subscription{Name: "会员", ExpiryDate: expiry, RemindDays: "7,3,1"})
	if err != nil {
		t.Fatal(err)
	}
	subs, _ := st.ListSubs()
	if len(subs) != 1 || subs[0].ExpiryDate.Format("2006-01-02") != "2027-01-31" {
		t.Fatalf("list subs: %+v", subs)
	}
	subUUID := subs[0].UUID
	if subUUID == "" {
		t.Fatal("sub should have a UUID")
	}
	sent, _ := st.ReminderSent(subUUID, "2027-01-31", 3)
	if sent {
		t.Fatal("reminder should not be sent yet")
	}
	if err := st.LogReminder(subUUID, "2027-01-31", 3, "邮件"); err != nil {
		t.Fatal(err)
	}
	sent, _ = st.ReminderSent(subUUID, "2027-01-31", 3)
	if !sent {
		t.Fatal("reminder should be marked sent")
	}

	// meta / settings
	if err := st.SetMeta("k", "v"); err != nil {
		t.Fatal(err)
	}
	v, ok, _ := st.GetMeta("k")
	if !ok || v != "v" {
		t.Fatalf("meta: %q ok=%v", v, ok)
	}
	if err := st.SetSetting("s", "1"); err != nil {
		t.Fatal(err)
	}
	sv, ok, _ := st.GetSetting("s")
	if !ok || sv != "1" {
		t.Fatalf("setting: %q ok=%v", sv, ok)
	}
}

func TestRenewSub(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Expiry one year ago with a yearly period -> renews to next year.
	exp := time.Now().AddDate(-1, 0, 0)
	id, err := st.AddSub(Subscription{Name: "域名", ExpiryDate: exp, RemindDays: "30,7,1", PeriodMonths: 12})
	if err != nil {
		t.Fatal(err)
	}
	next, err := st.RenewSub(id)
	if err != nil {
		t.Fatal(err)
	}
	want := exp.AddDate(2, 0, 0).Format("2006-01-02")
	if next != want {
		t.Fatalf("RenewSub = %s, want %s", next, want)
	}
	subs, err := st.ListSubs()
	if err != nil || len(subs) != 1 {
		t.Fatalf("ListSubs: %v %v", subs, err)
	}
	if subs[0].PeriodMonths != 12 || subs[0].ExpiryDate.Format("2006-01-02") != want {
		t.Fatalf("stored sub wrong: %+v", subs[0])
	}
}
