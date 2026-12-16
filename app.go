package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gen2brain/beeep"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"fyne.io/systray"

	"xiaoguanjia/internal/crypto"
	"xiaoguanjia/internal/favicon"
	"xiaoguanjia/internal/model"
	"xiaoguanjia/internal/notify"
	"xiaoguanjia/internal/remind"
	"xiaoguanjia/internal/secret"
	"xiaoguanjia/internal/store"
)

type App struct {
	ctx     context.Context
	store   *store.Store
	dataDir string

	mu       sync.Mutex
	vaultKey []byte

	smtpCfg   notify.SMTPConfig
	sendKey   string
	iyuuToken string
	autostart bool
	trayOn    bool
	quitting  bool

	// sync state
	deviceID     string
	syncURL      string
	syncToken    string
	remindSender string
	syncMu       sync.Mutex
	syncTimerMu  sync.Mutex
	syncTimer    *time.Timer
	lastSyncAt   time.Time
	lastSyncErr  string
}

func NewApp(st *store.Store, dataDir string) *App {
	return &App{store: st, dataDir: dataDir, trayOn: true}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.logf("UI ready (tray start: %v)", hasArg("--tray"))
	a.startReminders()
	a.startSyncLoop()
}

func (a *App) beforeClose(ctx context.Context) bool {
	if a.trayOn && !a.quitting {
		runtime.WindowHide(ctx)
		return true // prevent close, keep running in tray
	}
	return false
}

func (a *App) showWindow() {
	if a.ctx == nil {
		return
	}
	runtime.WindowShow(a.ctx)
	runtime.WindowUnminimise(a.ctx)
}

func (a *App) quit() {
	a.quitting = true
	systray.Quit()
	if a.ctx != nil {
		runtime.Quit(a.ctx)
	}
}

func (a *App) logf(format string, args ...interface{}) {
	logLine(fmt.Sprintf(format, args...))
}

// ---- settings ----

func (a *App) loadSettings() {
	get := func(k string) string {
		v, _, _ := a.store.GetSetting(k)
		return v
	}
	port, _ := strconv.Atoi(get("smtp_port"))
	if port == 0 {
		port = 465
	}
	tlsMode := get("smtp_tls")
	a.smtpCfg = notify.SMTPConfig{
		Host:        get("smtp_host"),
		Port:        port,
		Username:    get("smtp_user"),
		From:        get("smtp_from"),
		To:          get("smtp_to"),
		ImplicitTLS: tlsMode == "implicit",
		STARTTLS:    tlsMode == "starttls",
	}
	if enc := get("smtp_password_enc"); enc != "" {
		a.smtpCfg.Password = decryptSetting(enc)
	}
	if enc := get("serverchan_key_enc"); enc != "" {
		a.sendKey = decryptSetting(enc)
	}
	if enc := get("iyuu_token_enc"); enc != "" {
		a.iyuuToken = decryptSetting(enc)
	}
	a.autostart = get("autostart") == "1"
	if v := get("tray"); v != "" {
		a.trayOn = v == "1"
	}
	a.syncURL = get("sync_url")
	if enc := get("sync_token_enc"); enc != "" {
		a.syncToken = decryptSetting(enc)
	}
	a.remindSender = get("remind_sender")
	if a.remindSender != "desktop" && a.remindSender != "server" {
		if a.syncURL != "" {
			a.remindSender = "server"
		} else {
			a.remindSender = "desktop"
		}
	}
	if id, ok, _ := a.store.GetMeta("device_id"); ok && id != "" {
		a.deviceID = id
	} else {
		a.deviceID = "desktop-" + model.NewUUID()[:8]
		_ = a.store.SetMeta("device_id", a.deviceID)
	}
	a.store.SetDeviceID(a.deviceID)
}

func (a *App) saveSettings() {
	set := func(k, v string) { _ = a.store.SetSetting(k, v) }
	set("smtp_host", a.smtpCfg.Host)
	set("smtp_port", strconv.Itoa(a.smtpCfg.Port))
	set("smtp_user", a.smtpCfg.Username)
	set("smtp_from", a.smtpCfg.From)
	set("smtp_to", a.smtpCfg.To)
	tlsMode := "none"
	if a.smtpCfg.ImplicitTLS {
		tlsMode = "implicit"
	} else if a.smtpCfg.STARTTLS {
		tlsMode = "starttls"
	}
	set("smtp_tls", tlsMode)
	set("smtp_password_enc", encryptSetting(a.smtpCfg.Password))
	set("serverchan_key_enc", encryptSetting(a.sendKey))
	set("iyuu_token_enc", encryptSetting(a.iyuuToken))
	set("autostart", boolStr(a.autostart))
	set("tray", boolStr(a.trayOn))
	set("sync_url", a.syncURL)
	set("sync_token_enc", encryptSetting(a.syncToken))
	set("remind_sender", a.remindSender)
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func encryptSetting(plain string) string {
	if plain == "" {
		return ""
	}
	enc, err := secret.Protect([]byte(plain))
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(enc)
}

func decryptSetting(enc string) string {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return ""
	}
	plain, err := secret.Unprotect(raw)
	if err != nil {
		return ""
	}
	return string(plain)
}

// ---- vault key management ----

func (a *App) vaultInitialized() bool {
	_, ok, _ := a.store.GetMeta("vault_salt")
	return ok
}

func (a *App) vaultUnlocked() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.vaultKey != nil
}

func (a *App) setupVault(password string) error {
	salt, err := crypto.NewSalt()
	if err != nil {
		return err
	}
	key := crypto.DeriveKey(password, salt)
	verifier, err := crypto.MakeVerifier(key)
	if err != nil {
		return err
	}
	if err := a.store.SetMeta("vault_salt", base64.StdEncoding.EncodeToString(salt)); err != nil {
		return err
	}
	if err := a.store.SetMeta("vault_verifier", verifier); err != nil {
		return err
	}
	a.touchMeta()
	a.mu.Lock()
	a.vaultKey = key
	a.mu.Unlock()
	return nil
}

func (a *App) unlockVault(password string) bool {
	saltB64, ok, _ := a.store.GetMeta("vault_salt")
	if !ok {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return false
	}
	verifier, ok, _ := a.store.GetMeta("vault_verifier")
	if !ok {
		return false
	}
	key := crypto.DeriveKey(password, salt)
	if !crypto.CheckVerifier(key, verifier) {
		return false
	}
	a.mu.Lock()
	a.vaultKey = key
	a.mu.Unlock()
	return true
}

func (a *App) lockVault() {
	a.mu.Lock()
	for i := range a.vaultKey {
		a.vaultKey[i] = 0
	}
	a.vaultKey = nil
	a.mu.Unlock()
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "vault-locked")
	}
}

func (a *App) changeMasterPassword(oldPw, newPw string) error {
	if !a.unlockVault(oldPw) {
		return fmt.Errorf("当前主密码不正确")
	}
	a.mu.Lock()
	oldKey := a.vaultKey
	a.mu.Unlock()

	entries, err := a.store.ListVault()
	if err != nil {
		return err
	}
	salt, err := crypto.NewSalt()
	if err != nil {
		return err
	}
	newKey := crypto.DeriveKey(newPw, salt)
	for _, e := range entries {
		if e.PasswordEnc == "" && e.CvvEnc == "" {
			continue
		}
		if e.PasswordEnc != "" {
			plain, err := crypto.Decrypt(oldKey, e.PasswordEnc)
			if err != nil {
				return fmt.Errorf("解密已有条目失败，已中止")
			}
			enc, err := crypto.Encrypt(newKey, plain)
			if err != nil {
				return err
			}
			e.PasswordEnc = enc
		}
		if e.CvvEnc != "" {
			plain, err := crypto.Decrypt(oldKey, e.CvvEnc)
			if err != nil {
				return fmt.Errorf("解密已有条目失败，已中止")
			}
			enc, err := crypto.Encrypt(newKey, plain)
			if err != nil {
				return err
			}
			e.CvvEnc = enc
		}
		if err := a.store.UpdateVault(e); err != nil {
			return err
		}
	}
	subs, err := a.store.ListSubs()
	if err != nil {
		return err
	}
	for _, s := range subs {
		if s.PasswordEnc == "" {
			continue
		}
		plain, err := crypto.Decrypt(oldKey, s.PasswordEnc)
		if err != nil {
			return fmt.Errorf("解密已有条目失败，已中止")
		}
		enc, err := crypto.Encrypt(newKey, plain)
		if err != nil {
			return err
		}
		s.PasswordEnc = enc
		if err := a.store.UpdateSub(s); err != nil {
			return err
		}
	}
	verifier, err := crypto.MakeVerifier(newKey)
	if err != nil {
		return err
	}
	if err := a.store.SetMeta("vault_salt", base64.StdEncoding.EncodeToString(salt)); err != nil {
		return err
	}
	if err := a.store.SetMeta("vault_verifier", verifier); err != nil {
		return err
	}
	a.touchMeta()
	a.mu.Lock()
	a.vaultKey = newKey
	a.mu.Unlock()
	return nil
}

// ---- reminders ----

type appSender struct{ app *App }

func (s appSender) Send(title, body string) ([]string, error) {
	a := s.app
	a.mu.Lock()
	cfg := a.smtpCfg
	key := a.sendKey
	iyuu := a.iyuuToken
	a.mu.Unlock()

	var sent []string
	var errs []string
	emailConfigured := cfg.Host != "" && cfg.Username != "" && cfg.Password != ""
	if emailConfigured {
		if err := notify.SendEmail(cfg, title, body); err != nil {
			errs = append(errs, "邮件："+err.Error())
		} else {
			sent = append(sent, "邮件")
		}
	}
	if key != "" {
		if err := notify.SendServerChan(key, title, body); err != nil {
			errs = append(errs, "微信（Server酱）："+err.Error())
		} else {
			sent = append(sent, "微信（Server酱）")
		}
	}
	if iyuu != "" {
		if err := notify.SendIYUU(iyuu, title, body); err != nil {
			errs = append(errs, "微信（IYUU）："+err.Error())
		} else {
			sent = append(sent, "微信（IYUU）")
		}
	}
	_ = beeep.Notify(title, body, a.iconPath())
	if len(sent) == 0 {
		if !emailConfigured && key == "" && iyuu == "" {
			return []string{"弹窗"}, nil
		}
		return nil, fmt.Errorf("%s", strings.Join(errs, "；"))
	}
	return sent, nil
}

func (a *App) iconPath() string {
	path := filepath.Join(a.dataDir, "icon.png")
	if _, err := os.Stat(path); err != nil {
		_ = os.WriteFile(path, iconPNG, 0o644)
	}
	return path
}

func (a *App) startReminders() {
	go func() {
		time.Sleep(5 * time.Second)
		a.checkReminders()
		t := time.NewTicker(1 * time.Minute)
		defer t.Stop()
		for range t.C {
			a.checkReminders()
		}
	}()
}

func (a *App) checkReminders() []string {
	if a.remindSenderIsServer() {
		// The server sends reminders; the shared log syncs back down.
		return nil
	}
	lines := remind.Check(a.store, appSender{a}, time.Now())
	if len(lines) > 0 {
		a.scheduleSync() // push the reminder log promptly
	}
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "subs-updated")
	}
	return lines
}

// ================= bound methods (called from JS) =================

type MemoDTO struct {
	ID          int64           `json:"id"`
	Title       string          `json:"title"`
	Content     string          `json:"content"`
	UpdatedAt   string          `json:"updatedAt"`
	Attachments []AttachmentDTO `json:"attachments"`
}

func (a *App) ListMemos() ([]MemoDTO, error) {
	memos, err := a.store.ListMemos()
	if err != nil {
		return nil, err
	}
	all, err := a.store.ListAllAttachments()
	if err != nil {
		return nil, err
	}
	byMemo := map[string][]AttachmentDTO{}
	for _, att := range all {
		if att.Deleted {
			continue
		}
		byMemo[att.MemoUUID] = append(byMemo[att.MemoUUID], attachmentDTOFromMeta(att.AttachmentMeta))
	}
	out := make([]MemoDTO, 0, len(memos))
	for _, m := range memos {
		atts := byMemo[m.UUID]
		if atts == nil {
			atts = []AttachmentDTO{}
		}
		out = append(out, MemoDTO{
			ID: m.ID, Title: m.Title, Content: m.Content,
			UpdatedAt:   m.UpdatedAt.Format("2006-01-02 15:04"),
			Attachments: atts,
		})
	}
	return out, nil
}

func (a *App) SaveMemo(id int64, title, content string) (int64, error) {
	title = strings.TrimSpace(title)
	if title == "" && strings.TrimSpace(content) == "" {
		return 0, fmt.Errorf("备忘内容不能为空")
	}
	if title == "" {
		title = "无标题备忘"
	}
	if id == 0 {
		newID, err := a.store.AddMemo(title, content)
		if err == nil {
			a.scheduleSync()
		}
		return newID, err
	}
	err := a.store.UpdateMemo(id, title, content)
	if err == nil {
		a.scheduleSync()
	}
	return id, err
}

func (a *App) DeleteMemo(id int64) error {
	err := a.store.DeleteMemo(id)
	if err == nil {
		a.scheduleSync()
	}
	return err
}

// ---- vault bindings ----

type VaultStatusDTO struct {
	Initialized bool `json:"initialized"`
	Unlocked    bool `json:"unlocked"`
}

func (a *App) VaultStatus() VaultStatusDTO {
	return VaultStatusDTO{Initialized: a.vaultInitialized(), Unlocked: a.vaultUnlocked()}
}

func (a *App) SetupVault(password string) error {
	if a.vaultInitialized() {
		return fmt.Errorf("主密码已经设置过了")
	}
	if len([]rune(password)) < 6 {
		return fmt.Errorf("主密码至少 6 位")
	}
	if err := a.setupVault(password); err != nil {
		return err
	}
	a.scheduleSync()
	return nil
}

func (a *App) UnlockVault(password string) bool {
	return a.unlockVault(password)
}

func (a *App) LockVault() {
	a.lockVault()
}

func (a *App) ChangeMaster(oldPw, newPw string) error {
	if len([]rune(newPw)) < 6 {
		return fmt.Errorf("新主密码至少 6 位")
	}
	if err := a.changeMasterPassword(oldPw, newPw); err != nil {
		return err
	}
	a.scheduleSync()
	return nil
}

type CredDTO struct {
	ID          int64  `json:"id"`
	SiteName    string `json:"siteName"`
	URL         string `json:"url"`
	Username    string `json:"username"`
	Notes       string `json:"notes"`
	Category    string `json:"category"`
	Extra       string `json:"extra"`
	HasPassword bool   `json:"hasPassword"`
	HasCVV      bool   `json:"hasCvv"`
}

func (a *App) ListCreds() ([]CredDTO, error) {
	if !a.vaultUnlocked() {
		return nil, fmt.Errorf("保险箱已锁定")
	}
	entries, err := a.store.ListVault()
	if err != nil {
		return nil, err
	}
	out := make([]CredDTO, 0, len(entries))
	for _, e := range entries {
		out = append(out, CredDTO{
			ID: e.ID, SiteName: e.SiteName, URL: e.URL,
			Username: e.Username, Notes: e.Notes, Category: model.NormalizeCategory(e.Category),
			Extra: e.Extra, HasPassword: e.PasswordEnc != "", HasCVV: e.CvvEnc != "",
		})
	}
	return out, nil
}

func (a *App) GetPassword(id int64) (string, error) {
	a.mu.Lock()
	key := a.vaultKey
	a.mu.Unlock()
	if key == nil {
		return "", fmt.Errorf("保险箱已锁定")
	}
	entries, err := a.store.ListVault()
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.ID == id {
			if e.PasswordEnc == "" {
				return "", nil
			}
			plain, err := crypto.Decrypt(key, e.PasswordEnc)
			if err != nil {
				return "", fmt.Errorf("解密失败")
			}
			return string(plain), nil
		}
	}
	return "", fmt.Errorf("条目不存在")
}

func (a *App) SaveCred(id int64, siteName, url, username, password, notes, category, extra, cvv string) error {
	a.mu.Lock()
	key := a.vaultKey
	a.mu.Unlock()
	if key == nil {
		return fmt.Errorf("保险箱已锁定")
	}
	siteName = strings.TrimSpace(siteName)
	if siteName == "" {
		return fmt.Errorf("名称不能为空")
	}
	enc := ""
	if password != "" {
		var err error
		enc, err = crypto.Encrypt(key, []byte(password))
		if err != nil {
			return err
		}
	}
	cvvEnc := ""
	if cvv != "" {
		var err error
		cvvEnc, err = crypto.Encrypt(key, []byte(cvv))
		if err != nil {
			return err
		}
	}
	entry := store.VaultEntry{
		ID: id, SiteName: siteName, URL: strings.TrimSpace(url),
		Username: username, PasswordEnc: enc, Notes: notes,
		Category: model.NormalizeCategory(category), Extra: extra, CvvEnc: cvvEnc,
	}
	if id == 0 {
		_, err := a.store.AddVault(entry)
		if err == nil {
			a.scheduleSync()
		}
		return err
	}
	err := a.store.UpdateVault(entry)
	if err == nil {
		a.scheduleSync()
	}
	return err
}

func (a *App) DeleteCred(id int64) error {
	err := a.store.DeleteVault(id)
	if err == nil {
		a.scheduleSync()
	}
	return err
}

// GetCVV decrypts a credit card's security code.
func (a *App) GetCVV(id int64) (string, error) {
	a.mu.Lock()
	key := a.vaultKey
	a.mu.Unlock()
	if key == nil {
		return "", fmt.Errorf("保险箱已锁定")
	}
	entries, err := a.store.ListVault()
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.ID == id {
			if e.CvvEnc == "" {
				return "", nil
			}
			plain, err := crypto.Decrypt(key, e.CvvEnc)
			if err != nil {
				return "", fmt.Errorf("解密失败")
			}
			return string(plain), nil
		}
	}
	return "", fmt.Errorf("条目不存在")
}

func (a *App) GeneratePassword() string {
	const (
		lower  = "abcdefghijkmnpqrstuvwxyz"
		upper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		digits = "23456789"
		syms   = "!@#$%^&*_-+="
	)
	all := lower + upper + digits + syms
	pick := func(s string) byte {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(s))))
		return s[n.Int64()]
	}
	out := []byte{pick(lower), pick(upper), pick(digits), pick(syms)}
	for len(out) < 16 {
		out = append(out, pick(all))
	}
	for i := len(out) - 1; i > 0; i-- {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		j := int(n.Int64())
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// ---- subscription bindings ----

type SubDTO struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Expiry       string `json:"expiry"`
	RemindDays   string `json:"remindDays"`
	Price        string `json:"price"`
	Notes        string `json:"notes"`
	URL          string `json:"url"`
	Username     string `json:"username"`
	HasPassword  bool   `json:"hasPassword"`
	PeriodMonths int    `json:"periodMonths"`
	AutoRenew    bool   `json:"autoRenew"`
	DaysLeft     int    `json:"daysLeft"`
}

func (a *App) ListSubs() ([]SubDTO, error) {
	subs, err := a.store.ListSubs()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]SubDTO, 0, len(subs))
	for _, s := range subs {
		out = append(out, SubDTO{
			ID: s.ID, Name: s.Name,
			Expiry:     s.ExpiryDate.Format("2006-01-02"),
			RemindDays: s.RemindDays, Price: s.Price, Notes: s.Notes,
			URL: s.URL, Username: s.Username, HasPassword: s.PasswordEnc != "",
			PeriodMonths: model.NormalizePeriodMonths(s.PeriodMonths),
			AutoRenew:    s.AutoRenew,
			DaysLeft:     remind.DaysLeft(s.ExpiryDate, now),
		})
	}
	return out, nil
}

func (a *App) SaveSub(id int64, name, expiry, remindDays, price, notes string, autoRenew bool, url, username, password string, periodMonths int) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("名称不能为空")
	}
	exp, err := time.ParseInLocation("2006-01-02", expiry, time.Local)
	if err != nil {
		return fmt.Errorf("到期日期格式不正确")
	}
	if strings.TrimSpace(remindDays) == "" {
		remindDays = "7,3,1"
	}
	// The subscription password is encrypted with the vault key. While the
	// vault is locked, an existing password is kept untouched.
	a.mu.Lock()
	key := a.vaultKey
	a.mu.Unlock()
	enc := ""
	if key != nil {
		if password != "" {
			enc, err = crypto.Encrypt(key, []byte(password))
			if err != nil {
				return err
			}
		}
	} else if password != "" {
		return fmt.Errorf("请先在「账号密码」里解锁保险箱，再保存订阅密码")
	} else if id != 0 {
		if subs, lerr := a.store.ListSubs(); lerr == nil {
			for _, s := range subs {
				if s.ID == id {
					enc = s.PasswordEnc
				}
			}
		}
	}
	sub := store.Subscription{
		ID: id, Name: name, ExpiryDate: exp,
		RemindDays: remindDays, Price: strings.TrimSpace(price),
		Notes: notes, AutoRenew: autoRenew,
		URL: strings.TrimSpace(url), Username: strings.TrimSpace(username),
		PasswordEnc: enc, PeriodMonths: model.NormalizePeriodMonths(periodMonths),
	}
	if id == 0 {
		_, err := a.store.AddSub(sub)
		if err == nil {
			a.scheduleSync()
		}
		return err
	}
	err = a.store.UpdateSub(sub)
	if err == nil {
		a.scheduleSync()
	}
	return err
}

func (a *App) DeleteSub(id int64) error {
	err := a.store.DeleteSub(id)
	if err == nil {
		a.scheduleSync()
	}
	return err
}

// RenewSub advances the subscription's expiry by one period and
// returns the new expiry date (2006-01-02).
func (a *App) RenewSub(id int64) (string, error) {
	next, err := a.store.RenewSub(id)
	if err == nil {
		a.scheduleSync()
	}
	return next, err
}

// Favicon returns a data URI for the site's icon, fetched with
// browser-like headers from this machine. Empty string when none found.
func (a *App) Favicon(host string) string {
	data, ct, err := favicon.Fetch(host)
	if err != nil {
		return ""
	}
	return "data:" + ct + ";base64," + base64.StdEncoding.EncodeToString(data)
}

// GetSubPassword decrypts a subscription's saved password.
func (a *App) GetSubPassword(id int64) (string, error) {
	a.mu.Lock()
	key := a.vaultKey
	a.mu.Unlock()
	if key == nil {
		return "", fmt.Errorf("保险箱已锁定")
	}
	subs, err := a.store.ListSubs()
	if err != nil {
		return "", err
	}
	for _, s := range subs {
		if s.ID == id {
			if s.PasswordEnc == "" {
				return "", nil
			}
			plain, err := crypto.Decrypt(key, s.PasswordEnc)
			if err != nil {
				return "", fmt.Errorf("解密失败")
			}
			return string(plain), nil
		}
	}
	return "", fmt.Errorf("订阅不存在")
}

func (a *App) CheckReminders() string {
	if a.remindSenderIsServer() {
		msg, err := a.remoteRemindCheck()
		_, _ = a.syncNow()
		if err != nil {
			return "服务器提醒检查失败：" + err.Error()
		}
		return msg
	}
	lines := a.checkReminders()
	if len(lines) == 0 {
		return "检查完成：没有需要发送的提醒"
	}
	return "检查完成：\n" + strings.Join(lines, "\n")
}

// ---- settings bindings ----

type SettingsDTO struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	From         string `json:"from"`
	To           string `json:"to"`
	TLSMode      string `json:"tlsMode"`
	SendKey      string `json:"sendKey"`
	IYUU         string `json:"iyuu"`
	Autostart    bool   `json:"autostart"`
	Tray         bool   `json:"tray"`
	RemindSender string `json:"remindSender"`
}

func (a *App) GetSettings() SettingsDTO {
	a.mu.Lock()
	defer a.mu.Unlock()
	tlsMode := "none"
	if a.smtpCfg.ImplicitTLS {
		tlsMode = "implicit"
	} else if a.smtpCfg.STARTTLS {
		tlsMode = "starttls"
	}
	return SettingsDTO{
		Host: a.smtpCfg.Host, Port: a.smtpCfg.Port,
		Username: a.smtpCfg.Username, Password: a.smtpCfg.Password,
		From: a.smtpCfg.From, To: a.smtpCfg.To,
		TLSMode: tlsMode, SendKey: a.sendKey, IYUU: a.iyuuToken,
		Autostart: a.autostart, Tray: a.trayOn, RemindSender: a.remindSender,
	}
}

func (a *App) SaveSettings(s SettingsDTO) error {
	a.mu.Lock()
	a.smtpCfg = notify.SMTPConfig{
		Host: strings.TrimSpace(s.Host), Port: s.Port,
		Username: strings.TrimSpace(s.Username), Password: s.Password,
		From: strings.TrimSpace(s.From), To: strings.TrimSpace(s.To),
		ImplicitTLS: s.TLSMode == "implicit",
		STARTTLS:    s.TLSMode == "starttls",
	}
	a.sendKey = strings.TrimSpace(s.SendKey)
	a.iyuuToken = strings.TrimSpace(s.IYUU)
	a.autostart = s.Autostart
	a.trayOn = s.Tray
	if s.RemindSender == "desktop" {
		a.remindSender = "desktop"
	} else {
		a.remindSender = "server"
	}
	a.mu.Unlock()
	a.saveSettings()
	a.touchSettings()
	a.scheduleSync()
	if err := setAutostart(s.Autostart); err != nil {
		return fmt.Errorf("设置已保存，但开机自启设置失败：%v", err)
	}
	return nil
}

type PresetDTO struct {
	Name    string `json:"name"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	TLSMode string `json:"tlsMode"`
	Note    string `json:"note"`
}

func (a *App) Presets() []PresetDTO {
	order := []string{"QQ邮箱", "163邮箱", "Gmail", "Outlook"}
	out := make([]PresetDTO, 0, len(order))
	for _, name := range order {
		p, ok := notify.SMTPPresets[name]
		if !ok {
			continue
		}
		tlsMode := "none"
		if p.ImplicitTLS {
			tlsMode = "implicit"
		} else if p.STARTTLS {
			tlsMode = "starttls"
		}
		out = append(out, PresetDTO{Name: name, Host: p.Host, Port: p.Port, TLSMode: tlsMode, Note: p.Note})
	}
	return out
}

func (a *App) TestEmail(s SettingsDTO) string {
	cfg := notify.SMTPConfig{
		Host: strings.TrimSpace(s.Host), Port: s.Port,
		Username: strings.TrimSpace(s.Username), Password: s.Password,
		From: strings.TrimSpace(s.From), To: strings.TrimSpace(s.To),
		ImplicitTLS: s.TLSMode == "implicit",
		STARTTLS:    s.TLSMode == "starttls",
	}
	if err := notify.SendEmail(cfg, "小管家测试邮件", "这是一封来自小管家的测试邮件。\n\n如果你收到了它，说明邮件提醒已经配置成功，订阅到期前会按你设置的天数发邮件提醒你。"); err != nil {
		return "发送失败：" + err.Error()
	}
	return "测试邮件已发送，请查收（没收到请看垃圾箱）"
}

func (a *App) TestWeChat(sendKey string) string {
	sendKey = strings.TrimSpace(sendKey)
	if sendKey == "" {
		return "请先填写 Server酱 SendKey"
	}
	if err := notify.SendServerChan(sendKey, "小管家测试提醒", "这是一条来自小管家的测试提醒。\n\n如果你在微信里收到了它，说明微信提醒已经配置成功。"); err != nil {
		return "发送失败：" + err.Error()
	}
	return "已发送，请看微信「Server酱」服务号消息"
}

func (a *App) TestIYUU(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return "请先填写 IYUU 令牌"
	}
	if err := notify.SendIYUU(token, "小管家测试提醒", "这是一条来自小管家的测试提醒（IYUU 通道）。\n\n如果你在微信里收到了它，说明 IYUU 提醒已经配置成功。"); err != nil {
		return "发送失败：" + err.Error()
	}
	return "已发送，请看微信「爱语飞飞」服务号消息"
}

// ---- misc bindings ----

func (a *App) CopyText(text string, autoClear bool) {
	if a.ctx == nil {
		return
	}
	_ = runtime.ClipboardSetText(a.ctx, text)
	if autoClear {
		go func() {
			time.Sleep(30 * time.Second)
			if cur, err := runtime.ClipboardGetText(a.ctx); err == nil && cur == text {
				_ = runtime.ClipboardSetText(a.ctx, "")
			}
		}()
	}
}

func (a *App) OpenURL(url string) {
	if a.ctx == nil {
		return
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		url = "https://" + url
	}
	runtime.BrowserOpenURL(a.ctx, url)
}

func (a *App) GetDataDir() string {
	return a.dataDir
}

func (a *App) OpenDataDir() {
	_ = exec.Command("explorer", a.dataDir).Start()
}
