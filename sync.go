package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"xiaoguanjia/internal/syncclient"
)

// ---- sync configuration bindings ----

type SyncConfigDTO struct {
	URL    string `json:"url"`
	Token  string `json:"token"`
	Status string `json:"status"`
}

func (a *App) syncConfigured() bool {
	return a.syncURL != "" && a.syncToken != ""
}

func (a *App) syncStatusText() string {
	if !a.syncConfigured() {
		return "未开启同步：填上网页版服务器地址和同步令牌，保存后自动同步。"
	}
	if a.lastSyncErr != "" {
		return "上次同步失败：" + a.lastSyncErr
	}
	if a.lastSyncAt.IsZero() {
		return "已配置，等待首次同步…"
	}
	return "上次同步成功：" + a.lastSyncAt.Format("2006-01-02 15:04:05")
}

func (a *App) GetSyncConfig() SyncConfigDTO {
	return SyncConfigDTO{URL: a.syncURL, Token: a.syncToken, Status: a.syncStatusText()}
}

func (a *App) SaveSyncConfig(url, token string) (string, error) {
	url = strings.TrimRight(strings.TrimSpace(url), "/")
	token = strings.TrimSpace(token)
	if url != "" && !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return "", fmt.Errorf("服务器地址需要以 http:// 或 https:// 开头")
	}
	serverChanged := url != a.syncURL || (a.syncToken != "" && token != a.syncToken)
	a.syncURL = url
	a.syncToken = token
	a.saveSettings()
	if serverChanged {
		a.newSyncClient().ResetForNewServer()
	}
	if !a.syncConfigured() {
		return a.syncStatusText(), nil
	}
	if _, err := a.syncNow(); err != nil {
		return "", fmt.Errorf("同步失败：%v", err)
	}
	status := a.syncStatusText()
	if strings.HasPrefix(url, "http://") {
		status += "（提示：当前是 HTTP 连接，传输不加密，建议给服务器配 HTTPS）"
	}
	return status, nil
}

func (a *App) SyncNow() (string, error) {
	if !a.syncConfigured() {
		return "", fmt.Errorf("请先填写服务器地址和同步令牌")
	}
	if _, err := a.syncNow(); err != nil {
		return "", err
	}
	return a.syncStatusText(), nil
}

// ---- sync engine wiring ----

func (a *App) newSyncClient() *syncclient.Client {
	return &syncclient.Client{
		Store: a.store, BaseURL: a.syncURL, Token: a.syncToken, DeviceID: a.deviceID,
		Hooks: syncclient.Hooks{
			SettingsValues:      a.settingsValues,
			ApplySettingsValues: a.applySettingsValues,
			HasSettings:         a.hasAnySettings,
			VaultMeta: func() (string, string, bool) {
				salt, ok1, _ := a.store.GetMeta("vault_salt")
				verifier, ok2, _ := a.store.GetMeta("vault_verifier")
				return salt, verifier, ok1 && ok2
			},
			ApplyVaultMeta: func(salt, verifier string) bool {
				oldVerifier, _, _ := a.store.GetMeta("vault_verifier")
				_ = a.store.SetMeta("vault_salt", salt)
				_ = a.store.SetMeta("vault_verifier", verifier)
				return verifier != oldVerifier
			},
		},
	}
}

func (a *App) touchSettings() { a.newSyncClient().TouchSettings() }
func (a *App) touchMeta()     { a.newSyncClient().TouchMeta() }

func (a *App) startSyncLoop() {
	go func() {
		time.Sleep(3 * time.Second)
		if a.syncConfigured() {
			_, _ = a.syncNow()
		}
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for range t.C {
			if a.syncConfigured() {
				_, _ = a.syncNow()
			}
		}
	}()
}

func (a *App) scheduleSync() {
	if !a.syncConfigured() {
		return
	}
	a.syncTimerMu.Lock()
	defer a.syncTimerMu.Unlock()
	if a.syncTimer != nil {
		a.syncTimer.Stop()
	}
	a.syncTimer = time.AfterFunc(2*time.Second, func() { _, _ = a.syncNow() })
}

func (a *App) syncNow() (bool, error) {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	res, err := a.newSyncClient().Sync()
	if err != nil {
		a.lastSyncErr = err.Error()
		a.logf("sync failed: %v", err)
		return false, err
	}
	a.lastSyncAt = time.Now()
	a.lastSyncErr = ""
	if res.VerifierChanged && a.vaultUnlocked() {
		a.mu.Lock()
		for i := range a.vaultKey {
			a.vaultKey[i] = 0
		}
		a.vaultKey = nil
		a.mu.Unlock()
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "vault-locked-sync")
		}
	}
	if res.Changed && a.ctx != nil {
		runtime.EventsEmit(a.ctx, "data-synced")
	}
	return res.Changed, nil
}

func (a *App) remoteRemindCheck() (string, error) {
	return a.newSyncClient().RemoteRemindCheck()
}

// remindSenderIsServer reports whether reminders are delegated to the server.
func (a *App) remindSenderIsServer() bool {
	return a.syncConfigured() && a.remindSender != "desktop"
}

// ---- settings blob conversion ----

func (a *App) hasAnySettings() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.smtpCfg.Host != "" || a.smtpCfg.Username != "" || a.smtpCfg.Password != "" ||
		a.sendKey != "" || a.iyuuToken != ""
}

func (a *App) settingsValues() map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	tlsMode := "none"
	if a.smtpCfg.ImplicitTLS {
		tlsMode = "implicit"
	} else if a.smtpCfg.STARTTLS {
		tlsMode = "starttls"
	}
	return map[string]string{
		"smtp_host": a.smtpCfg.Host, "smtp_port": strconv.Itoa(a.smtpCfg.Port),
		"smtp_user": a.smtpCfg.Username, "smtp_password": a.smtpCfg.Password,
		"smtp_from": a.smtpCfg.From, "smtp_to": a.smtpCfg.To,
		"smtp_tls": tlsMode, "serverchan_key": a.sendKey,
		"iyuu_token": a.iyuuToken, "autostart": boolStr(a.autostart),
		"tray": boolStr(a.trayOn), "remind_sender": a.remindSender,
	}
}

func (a *App) applySettingsValues(v map[string]string) {
	port, _ := strconv.Atoi(v["smtp_port"])
	if port == 0 {
		port = 465
	}
	a.mu.Lock()
	a.smtpCfg.Host = v["smtp_host"]
	a.smtpCfg.Port = port
	a.smtpCfg.Username = v["smtp_user"]
	a.smtpCfg.Password = v["smtp_password"]
	a.smtpCfg.From = v["smtp_from"]
	a.smtpCfg.To = v["smtp_to"]
	a.smtpCfg.ImplicitTLS = v["smtp_tls"] == "implicit"
	a.smtpCfg.STARTTLS = v["smtp_tls"] == "starttls"
	a.sendKey = v["serverchan_key"]
	a.iyuuToken = v["iyuu_token"]
	a.autostart = v["autostart"] == "1"
	a.trayOn = v["tray"] != "0"
	if v["remind_sender"] == "desktop" {
		a.remindSender = "desktop"
	} else {
		a.remindSender = "server"
	}
	autostart := a.autostart
	a.mu.Unlock()
	a.saveSettings()
	_ = setAutostart(autostart)
}
