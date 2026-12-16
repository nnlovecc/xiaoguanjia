package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"xiaoguanjia/internal/crypto"
	"xiaoguanjia/internal/model"
	"xiaoguanjia/internal/remind"
	"xiaoguanjia/internal/store"
	"xiaoguanjia/internal/syncclient"
)

// Integration test: real HTTP server + real MySQL (MariaDB) + two desktop
// sync clients. Skipped unless XGJ_TEST_MYSQL_DSN is set.
func TestSyncIntegration(t *testing.T) {
	dsn := os.Getenv("XGJ_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("XGJ_TEST_MYSQL_DSN not set")
	}
	initServerKey("test-secret")
	st, err := OpenMySQL(dsn)
	if err != nil {
		t.Fatalf("open mysql: %v", err)
	}
	// Clean slate.
	for _, tbl := range []string{"memos", "vault_entries", "subscriptions", "reminder_log", "sync_blobs", "kv", "sessions", "memo_attachments"} {
		if _, err := st.db.Exec("DELETE FROM " + tbl); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`UPDATE sync_counter SET seq = 0 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}

	loc, _ := time.LoadLocation("Asia/Urumqi")
	srv := &Server{cfg: Config{}, store: st, loc: loc, limiter: newLoginLimiter()}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", srv.handleState)
	mux.HandleFunc("POST /api/setup", srv.handleSetup)
	mux.HandleFunc("POST /api/login", srv.handleLogin)
	mux.HandleFunc("GET /api/memos", srv.handleListMemos)
	mux.HandleFunc("POST /api/memos", srv.handleSaveMemo)
	mux.HandleFunc("DELETE /api/memos/", srv.handleDeleteMemo)
	mux.HandleFunc("POST /api/memos/", srv.handleUploadAttachment)
	mux.HandleFunc("GET /api/memos/", srv.handleListAttachments)
	mux.HandleFunc("GET /api/attachments", srv.handleListAllAttachmentsSync)
	mux.HandleFunc("GET /api/attachments/", srv.handleDownloadAttachment)
	mux.HandleFunc("DELETE /api/attachments/", srv.handleDeleteAttachment)
	mux.HandleFunc("GET /api/creds", srv.handleListCreds)
	mux.HandleFunc("POST /api/creds", srv.handleSaveCred)
	mux.HandleFunc("GET /api/vault/meta", srv.handleGetVaultMeta)
	mux.HandleFunc("POST /api/vault/meta", srv.handleSaveVaultMeta)
	mux.HandleFunc("GET /api/subs", srv.handleListSubs)
	mux.HandleFunc("POST /api/subs", srv.handleSaveSub)
	mux.HandleFunc("GET /api/settings", srv.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", srv.handleSaveSettings)
	mux.HandleFunc("POST /api/remind/check", srv.handleRemindCheck)
	mux.HandleFunc("POST /api/sync", srv.handleSync)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Setup web password, capture sync token + session cookie.
	resp, err := http.Post(ts.URL+"/api/setup", "application/json", bytes.NewReader([]byte(`{"password":"loginpass1"}`)))
	if err != nil {
		t.Fatal(err)
	}
	var setupOut struct{ SyncToken string }
	_ = json.NewDecoder(resp.Body).Decode(&setupOut)
	resp.Body.Close()
	if setupOut.SyncToken == "" {
		t.Fatal("setup did not return sync token")
	}
	var cookieVal string
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			cookieVal = c.Value
		}
	}
	if cookieVal == "" {
		t.Fatal("setup did not set session cookie")
	}
	token := setupOut.SyncToken

	// Wrong token must be rejected.
	badReq, _ := http.NewRequest("POST", ts.URL+"/api/sync", bytes.NewReader([]byte(`{"deviceId":"x","cursor":0}`)))
	badReq.Header.Set("Authorization", "Bearer wrong-token")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: got %d, want 401", badResp.StatusCode)
	}

	// --- desktop A ---
	type device struct {
		store    *store.Store
		client   *syncclient.Client
		settings map[string]string
	}
	newDevice := func(name string) *device {
		dst, err := store.Open(filepath.Join(t.TempDir(), name+".db"))
		if err != nil {
			t.Fatal(err)
		}
		d := &device{store: dst, settings: map[string]string{}}
		dst.SetDeviceID(name)
		d.client = &syncclient.Client{
			Store: dst, BaseURL: ts.URL, Token: token, DeviceID: name,
			Hooks: syncclient.Hooks{
				SettingsValues:      func() map[string]string { return d.settings },
				ApplySettingsValues: func(v map[string]string) { d.settings = v },
				HasSettings:         func() bool { return d.settings["smtp_host"] != "" },
				VaultMeta: func() (string, string, bool) {
					salt, ok1, _ := dst.GetMeta("vault_salt")
					verifier, ok2, _ := dst.GetMeta("vault_verifier")
					return salt, verifier, ok1 && ok2
				},
				ApplyVaultMeta: func(salt, verifier string) bool {
					old, _, _ := dst.GetMeta("vault_verifier")
					_ = dst.SetMeta("vault_salt", salt)
					_ = dst.SetMeta("vault_verifier", verifier)
					return verifier != old
				},
			},
		}
		return d
	}
	devA := newDevice("desktop-a")
	devB := newDevice("desktop-b")
	syncOK := func(d *device, label string) syncclient.Result {
		res, err := d.client.Sync()
		if err != nil {
			t.Fatalf("%s sync: %v", label, err)
		}
		return res
	}

	// A creates data: memo, sub expiring in 3 days, vault + cred, settings.
	if _, err := devA.store.AddMemo("购物清单", "牛奶、鸡蛋"); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().AddDate(0, 0, 3)
	subID, err := devA.store.AddSub(store.Subscription{
		Name: "东京 VPS", ExpiryDate: expiry, RemindDays: "7,3,1", Price: "€14.97/年",
		URL: "https://example.com/panel", Username: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = subID
	salt, _ := crypto.NewSalt()
	keyA := crypto.DeriveKey("master-pass-a", salt)
	verifier, _ := crypto.MakeVerifier(keyA)
	_ = devA.store.SetMeta("vault_salt", base64.StdEncoding.EncodeToString(salt))
	_ = devA.store.SetMeta("vault_verifier", verifier)
	devA.client.TouchMeta()
	subEnc, _ := crypto.Encrypt(keyA, []byte("sub-secret"))
	if err := devA.store.UpdateSub(store.Subscription{
		ID: subID, Name: "东京 VPS", ExpiryDate: expiry, RemindDays: "7,3,1", Price: "€14.97/年",
		URL: "https://example.com/panel", Username: "admin", PasswordEnc: subEnc,
	}); err != nil {
		t.Fatal(err)
	}
	enc, _ := crypto.Encrypt(keyA, []byte("6222021234567890"))
	cvvEnc, _ := crypto.Encrypt(keyA, []byte("321"))
	cardExtra := `{"cardType":"credit","brand":"银联","expMonth":"08","expYear":"2028","last4":"7890"}`
	if _, err := devA.store.AddVault(store.VaultEntry{
		SiteName: "中国工商银行", Username: "张三", PasswordEnc: enc, Category: "bank",
		Extra: cardExtra, CvvEnc: cvvEnc,
	}); err != nil {
		t.Fatal(err)
	}
	devA.settings = map[string]string{
		"smtp_host": "smtp.qq.com", "smtp_port": "465", "smtp_user": "a@qq.com",
		"smtp_password": "authcode", "smtp_tls": "implicit", "remind_sender": "server",
	}
	devA.client.TouchSettings()
	syncOK(devA, "A initial")

	// B syncs and must see everything.
	syncOK(devB, "B initial")
	memosB, _ := devB.store.ListMemos()
	if len(memosB) != 1 || memosB[0].Title != "购物清单" {
		t.Fatalf("B memos: %+v", memosB)
	}
	subsB, _ := devB.store.ListSubs()
	if len(subsB) != 1 || subsB[0].Name != "东京 VPS" {
		t.Fatalf("B subs: %+v", subsB)
	}
	if subsB[0].URL != "https://example.com/panel" || subsB[0].Username != "admin" {
		t.Fatalf("B sub url/username: %+v", subsB[0])
	}
	subPlain, err := crypto.Decrypt(keyA, subsB[0].PasswordEnc)
	if err != nil || string(subPlain) != "sub-secret" {
		t.Fatalf("B sub password: %q err=%v", subPlain, err)
	}
	subUUID := subsB[0].UUID
	credsB, _ := devB.store.ListVault()
	if len(credsB) != 1 || credsB[0].SiteName != "中国工商银行" {
		t.Fatalf("B creds: %+v", credsB)
	}
	if credsB[0].Category != "bank" {
		t.Fatalf("B cred category: %q, want bank", credsB[0].Category)
	}
	if credsB[0].Extra != cardExtra {
		t.Fatalf("B cred extra: %q, want %q", credsB[0].Extra, cardExtra)
	}
	saltB64, ok, _ := devB.store.GetMeta("vault_salt")
	if !ok {
		t.Fatal("B missing vault meta")
	}
	saltB, _ := base64.StdEncoding.DecodeString(saltB64)
	keyB := crypto.DeriveKey("master-pass-a", saltB)
	plain, err := crypto.Decrypt(keyB, credsB[0].PasswordEnc)
	if err != nil || string(plain) != "6222021234567890" {
		t.Fatalf("B decrypt: %q err=%v", plain, err)
	}
	cvvPlain, err := crypto.Decrypt(keyB, credsB[0].CvvEnc)
	if err != nil || string(cvvPlain) != "321" {
		t.Fatalf("B cvv decrypt: %q err=%v", cvvPlain, err)
	}
	if devB.settings["smtp_host"] != "smtp.qq.com" {
		t.Fatalf("B settings not synced: %v", devB.settings)
	}

	// B edits memo, adds another, deletes nothing yet; A pulls.
	memoB := memosB[0]
	if err := devB.store.UpdateMemo(memoB.ID, "购物清单（已改）", "牛奶、鸡蛋、面包"); err != nil {
		t.Fatal(err)
	}
	if _, err := devB.store.AddMemo("B 的备忘", "来自第二台设备"); err != nil {
		t.Fatal(err)
	}
	syncOK(devB, "B edit")
	syncOK(devA, "A pull")
	memosA, _ := devA.store.ListMemos()
	if len(memosA) != 2 {
		t.Fatalf("A memos after pull: %d", len(memosA))
	}
	found := false
	for _, m := range memosA {
		if m.Title == "购物清单（已改）" {
			found = true
		}
	}
	if !found {
		t.Fatalf("A did not receive B's edit: %+v", memosA)
	}

	// Conflict: both edit the same memo; later edit (B) must win everywhere.
	var targetA store.Memo
	for _, m := range memosA {
		if m.Title == "购物清单（已改）" {
			targetA = m
		}
	}
	if err := devA.store.UpdateMemo(targetA.ID, "A 的版本", "a"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	memosB2, _ := devB.store.ListMemos()
	var targetB store.Memo
	for _, m := range memosB2 {
		if m.UUID == targetA.UUID {
			targetB = m
		}
	}
	if err := devB.store.UpdateMemo(targetB.ID, "B 的版本", "b"); err != nil {
		t.Fatal(err)
	}
	syncOK(devA, "A conflict push")
	syncOK(devB, "B conflict push")
	syncOK(devA, "A conflict pull")
	for _, d := range []*device{devA, devB} {
		ms, _ := d.store.ListMemos()
		for _, m := range ms {
			if m.UUID == targetA.UUID && m.Title != "B 的版本" {
				t.Fatalf("conflict: got %q, want B 的版本", m.Title)
			}
		}
	}

	// Deletion propagates.
	memosB3, _ := devB.store.ListMemos()
	for _, m := range memosB3 {
		if m.Title == "B 的备忘" {
			if err := devB.store.DeleteMemo(m.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	syncOK(devB, "B delete")
	syncOK(devA, "A delete pull")
	memosA2, _ := devA.store.ListMemos()
	if len(memosA2) != 1 {
		t.Fatalf("A memos after delete: %d (%+v)", len(memosA2), memosA2)
	}

	// Web CRUD: create a memo through the session API; A must pull it.
	webReq, _ := http.NewRequest("POST", ts.URL+"/api/memos", bytes.NewReader([]byte(`{"title":"网页备忘","content":"在网页上写的"}`)))
	webReq.Header.Set("Content-Type", "application/json")
	webReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookieVal})
	webResp, err := http.DefaultClient.Do(webReq)
	if err != nil {
		t.Fatal(err)
	}
	webResp.Body.Close()
	if webResp.StatusCode != 200 {
		t.Fatalf("web memo create: %d", webResp.StatusCode)
	}
	syncOK(devA, "A web pull")
	memosA3, _ := devA.store.ListMemos()
	found = false
	for _, m := range memosA3 {
		if m.Title == "网页备忘" {
			found = true
		}
	}
	if !found {
		t.Fatalf("A did not receive web memo: %+v", memosA3)
	}

	// Reminder dedupe: server sends once; desktop sees the log after sync
	// and does not send again.
	fake := &fakeSender{}
	lines := remind.Check(st, fake, time.Now().In(loc))
	if len(lines) != 1 || fake.count != 1 {
		t.Fatalf("server remind: lines=%v sends=%d", lines, fake.count)
	}
	lines = remind.Check(st, fake, time.Now().In(loc))
	if len(lines) != 0 || fake.count != 1 {
		t.Fatalf("server remind second: lines=%v sends=%d", lines, fake.count)
	}
	syncOK(devA, "A log pull")
	sent, err := devA.store.ReminderSent(subUUID, expiry.Format("2006-01-02"), 3*86400)
	if err != nil || !sent {
		t.Fatalf("A reminder log after sync: sent=%v err=%v", sent, err)
	}
	fakeA := &fakeSender{}
	linesA := remind.Check(devA.store, fakeA, time.Now())
	if len(linesA) != 0 || fakeA.count != 0 {
		t.Fatalf("desktop must not re-send: lines=%v sends=%d", linesA, fakeA.count)
	}

	// Master password change on B propagates; A sees verifier change and
	// can decrypt with the new key.
	credsB2, _ := devB.store.ListVault()
	salt2, _ := crypto.NewSalt()
	keyB2 := crypto.DeriveKey("master-pass-b", salt2)
	verifier2, _ := crypto.MakeVerifier(keyB2)
	for _, e := range credsB2 {
		if e.PasswordEnc == "" && e.CvvEnc == "" {
			continue
		}
		if e.PasswordEnc != "" {
			pt, err := crypto.Decrypt(keyB, e.PasswordEnc)
			if err != nil {
				t.Fatal(err)
			}
			e.PasswordEnc, _ = crypto.Encrypt(keyB2, pt)
		}
		if e.CvvEnc != "" {
			pt, err := crypto.Decrypt(keyB, e.CvvEnc)
			if err != nil {
				t.Fatal(err)
			}
			e.CvvEnc, _ = crypto.Encrypt(keyB2, pt)
		}
		if err := devB.store.UpdateVault(e); err != nil {
			t.Fatal(err)
		}
	}
	subsB2, _ := devB.store.ListSubs()
	for _, s := range subsB2 {
		if s.PasswordEnc == "" {
			continue
		}
		pt, err := crypto.Decrypt(keyB, s.PasswordEnc)
		if err != nil {
			t.Fatal(err)
		}
		s.PasswordEnc, _ = crypto.Encrypt(keyB2, pt)
		if err := devB.store.UpdateSub(s); err != nil {
			t.Fatal(err)
		}
	}
	_ = devB.store.SetMeta("vault_salt", base64.StdEncoding.EncodeToString(salt2))
	_ = devB.store.SetMeta("vault_verifier", verifier2)
	devB.client.TouchMeta()
	syncOK(devB, "B master change")
	res := syncOK(devA, "A master pull")
	if !res.VerifierChanged {
		t.Fatal("A should report verifier changed")
	}
	credsA, _ := devA.store.ListVault()
	saltA64, _, _ := devA.store.GetMeta("vault_salt")
	saltA, _ := base64.StdEncoding.DecodeString(saltA64)
	keyA2 := crypto.DeriveKey("master-pass-b", saltA)
	plain2, err := crypto.Decrypt(keyA2, credsA[0].PasswordEnc)
	if err != nil || string(plain2) != "6222021234567890" {
		t.Fatalf("A decrypt after master change: %q err=%v", plain2, err)
	}
	cvv2, err := crypto.Decrypt(keyA2, credsA[0].CvvEnc)
	if err != nil || string(cvv2) != "321" {
		t.Fatalf("A cvv decrypt after master change: %q err=%v", cvv2, err)
	}
	subsA2, _ := devA.store.ListSubs()
	subPlain2, err := crypto.Decrypt(keyA2, subsA2[0].PasswordEnc)
	if err != nil || string(subPlain2) != "sub-secret" {
		t.Fatalf("A sub password after master change: %q err=%v", subPlain2, err)
	}

	// Settings change on B propagates to A.
	devB.settings["smtp_host"] = "smtp.163.com"
	devB.client.TouchSettings()
	syncOK(devB, "B settings")
	syncOK(devA, "A settings pull")
	if devA.settings["smtp_host"] != "smtp.163.com" {
		t.Fatalf("A settings: %v", devA.settings)
	}

	// --- server database wiped and re-initialized: A must recover ---
	for _, tbl := range []string{"memos", "vault_entries", "subscriptions", "reminder_log", "sync_blobs", "kv", "sessions"} {
		if _, err := st.db.Exec("DELETE FROM " + tbl); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`UPDATE sync_counter SET seq = 0 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	resp2, err := http.Post(ts.URL+"/api/setup", "application/json", bytes.NewReader([]byte(`{"password":"loginpass1"}`)))
	var setup2 struct{ SyncToken string }
	_ = json.NewDecoder(resp2.Body).Decode(&setup2)
	resp2.Body.Close()
	if setup2.SyncToken == "" {
		t.Fatal("re-setup did not return sync token")
	}
	devA.client.Token = setup2.SyncToken
	devB.client.Token = setup2.SyncToken
	resReset := syncOK(devA, "A after wipe")
	if !resReset.ServerReset {
		t.Fatal("A should detect server reset")
	}
	srvMemos, _ := st.ListMemos()
	if len(srvMemos) != 2 {
		t.Fatalf("server memos after recovery: %+v", srvMemos)
	}
	titles := map[string]bool{}
	for _, m := range srvMemos {
		titles[m.Title] = true
	}
	if !titles["B 的版本"] || !titles["网页备忘"] {
		t.Fatalf("server memo titles after recovery: %+v", srvMemos)
	}
	srvCreds, _ := st.ListCreds()
	if len(srvCreds) != 1 || srvCreds[0].SiteName != "中国工商银行" || srvCreds[0].CvvEnc == "" {
		t.Fatalf("server creds after recovery: %+v", srvCreds)
	}
	if meta, err := st.GetMeta(); err != nil || meta == nil {
		t.Fatalf("server vault meta missing after recovery: %v %v", meta, err)
	}
	syncOK(devB, "B after wipe")
	credsB4, _ := devB.store.ListVault()
	if len(credsB4) != 1 {
		t.Fatalf("B creds after recovery (dupes?): %+v", credsB4)
	}
	memosB4, _ := devB.store.ListMemos()
	if len(memosB4) != 2 {
		t.Fatalf("B memos after recovery (dupes?): %+v", memosB4)
	}

	fmt.Println("integration OK")
}

type fakeSender struct{ count int }

func (f *fakeSender) Send(title, body string) ([]string, error) {
	f.count++
	return []string{"邮件"}, nil
}

var _ = model.NowStr
