// Package syncclient implements the desktop side of 小管家 sync:
// push local changes to the server, pull remote changes, merge with
// last-write-wins. Version bookkeeping lives in the store's meta table
// under these keys: sync_cursor, settings_updated_at, settings_device_id,
// settings_pushed_at, meta_updated_at, meta_device_id, meta_pushed_at,
// log_pushed_id.
package syncclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"xiaoguanjia/internal/model"
	"xiaoguanjia/internal/store"
)

// Hooks connect the sync engine to app-specific state (settings fields,
// vault meta) that lives outside the store tables.
type Hooks struct {
	// SettingsValues returns the current settings as sync key-values.
	SettingsValues func() map[string]string
	// ApplySettingsValues applies synced settings to the app.
	ApplySettingsValues func(values map[string]string)
	// HasSettings reports whether any meaningful setting is configured.
	HasSettings func() bool
	// VaultMeta returns the vault salt/verifier, ok=false if not set up.
	VaultMeta func() (salt, verifier string, ok bool)
	// ApplyVaultMeta stores synced vault meta; returns true if the
	// verifier changed (master password changed elsewhere).
	ApplyVaultMeta func(salt, verifier string) (verifierChanged bool)
}

type Client struct {
	Store    *store.Store
	BaseURL  string
	Token    string
	DeviceID string
	Hooks    Hooks
	HTTP     *http.Client
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *Client) metaGet(key string) string {
	v, _, _ := c.Store.GetMeta(key)
	return v
}

func (c *Client) metaSet(key, value string) { _ = c.Store.SetMeta(key, value) }

// TouchSettings stamps the settings blob as locally modified.
func (c *Client) TouchSettings() {
	c.metaSet("settings_updated_at", model.NowStr())
	c.metaSet("settings_device_id", c.DeviceID)
}

// TouchMeta stamps the vault meta blob as locally modified.
func (c *Client) TouchMeta() {
	c.metaSet("meta_updated_at", model.NowStr())
	c.metaSet("meta_device_id", c.DeviceID)
}

// ResetForNewServer clears sync cursors and marks everything for re-upload.
func (c *Client) ResetForNewServer() {
	c.metaSet("sync_cursor", "0")
	c.metaSet("settings_pushed_at", "")
	c.metaSet("meta_pushed_at", "")
	c.metaSet("log_pushed_id", "0")
	_ = c.Store.MarkAllDirty()
}

type Result struct {
	Changed         bool
	VerifierChanged bool
	// ServerReset is set when the server's sequence went backwards,
	// which means its database was wiped or replaced.
	ServerReset bool
}

// Sync performs one push/pull round, plus a bootstrap round when the
// server has no settings/meta yet and local ones were never stamped.
func (c *Client) Sync() (Result, error) {
	res, err := c.round()
	if err != nil {
		return res, err
	}
	if res.ServerReset {
		// The server lost its data (fresh database). Re-upload everything
		// this device has so the web version and other devices recover.
		c.ResetForNewServer()
		res2, err := c.round()
		if err != nil {
			return res, err
		}
		res.Changed = res.Changed || res2.Changed
		res.VerifierChanged = res.VerifierChanged || res2.VerifierChanged
	}
	needSecond := false
	if c.metaGet("settings_pushed_at") == "" && c.Hooks.HasSettings != nil && c.Hooks.HasSettings() {
		c.TouchSettings()
		needSecond = true
	}
	if c.metaGet("meta_pushed_at") == "" && c.Hooks.VaultMeta != nil {
		if _, _, ok := c.Hooks.VaultMeta(); ok {
			c.TouchMeta()
			needSecond = true
		}
	}
	if needSecond {
		res2, err := c.round()
		if err != nil {
			return res, err
		}
		res.Changed = res.Changed || res2.Changed
		res.VerifierChanged = res.VerifierChanged || res2.VerifierChanged
	}
	// Attachments reconcile after memos so uploads find their memo.
	if attChanged, err := c.syncAttachments(); err != nil {
		return res, err
	} else if attChanged {
		res.Changed = true
	}
	return res, nil
}

func (c *Client) round() (Result, error) {
	var res Result
	cursor, _ := strconv.ParseInt(c.metaGet("sync_cursor"), 10, 64)
	logPushedID, _ := strconv.ParseInt(c.metaGet("log_pushed_id"), 10, 64)

	memos, err := c.Store.DirtyMemos()
	if err != nil {
		return res, err
	}
	creds, err := c.Store.DirtyCreds()
	if err != nil {
		return res, err
	}
	subs, err := c.Store.DirtySubs()
	if err != nil {
		return res, err
	}
	logs, maxLogID, err := c.Store.ListReminderLogSince(logPushedID)
	if err != nil {
		return res, err
	}

	push := model.SyncPush{
		DeviceID: c.DeviceID, Cursor: cursor,
		Memos: memos, Creds: creds, Subs: subs, ReminderLog: logs,
	}
	if su := c.metaGet("settings_updated_at"); su != "" && su != c.metaGet("settings_pushed_at") && c.Hooks.SettingsValues != nil {
		push.Settings = &model.SettingsSync{
			Values:    c.Hooks.SettingsValues(),
			UpdatedAt: su,
			DeviceID:  c.metaGet("settings_device_id"),
		}
	}
	if mu := c.metaGet("meta_updated_at"); mu != "" && mu != c.metaGet("meta_pushed_at") && c.Hooks.VaultMeta != nil {
		if salt, verifier, ok := c.Hooks.VaultMeta(); ok {
			push.Meta = &model.MetaSync{
				VaultSalt: salt, VaultVerifier: verifier,
				UpdatedAt: mu, DeviceID: c.metaGet("meta_device_id"),
			}
		}
	}

	pull, err := c.postSync(push)
	if err != nil {
		return res, err
	}
	if cursor > 0 && pull.Cursor < cursor {
		res.ServerReset = true
	}

	if changed, err := c.Store.ApplyMemoSync(pull.Memos); err != nil {
		return res, err
	} else if changed {
		res.Changed = true
	}
	if changed, err := c.Store.ApplyCredSync(pull.Creds); err != nil {
		return res, err
	} else if changed {
		res.Changed = true
	}
	if changed, err := c.Store.ApplySubSync(pull.Subs); err != nil {
		return res, err
	} else if changed {
		res.Changed = true
	}
	if len(pull.ReminderLog) > 0 {
		if err := c.Store.ApplyReminderLog(pull.ReminderLog); err != nil {
			return res, err
		}
		res.Changed = true
	}

	if pull.Settings != nil {
		cmp := model.CompareVersions(pull.Settings.UpdatedAt, pull.Settings.DeviceID,
			c.metaGet("settings_updated_at"), c.metaGet("settings_device_id"))
		if cmp > 0 {
			if c.Hooks.ApplySettingsValues != nil {
				c.Hooks.ApplySettingsValues(pull.Settings.Values)
			}
			c.metaSet("settings_updated_at", pull.Settings.UpdatedAt)
			c.metaSet("settings_device_id", pull.Settings.DeviceID)
			c.metaSet("settings_pushed_at", pull.Settings.UpdatedAt)
			res.Changed = true
		} else if cmp == 0 {
			c.metaSet("settings_pushed_at", pull.Settings.UpdatedAt)
		}
	} else if push.Settings != nil {
		c.metaSet("settings_pushed_at", push.Settings.UpdatedAt)
	}

	if pull.Meta != nil {
		cmp := model.CompareVersions(pull.Meta.UpdatedAt, pull.Meta.DeviceID,
			c.metaGet("meta_updated_at"), c.metaGet("meta_device_id"))
		if cmp > 0 {
			if c.Hooks.ApplyVaultMeta != nil {
				if c.Hooks.ApplyVaultMeta(pull.Meta.VaultSalt, pull.Meta.VaultVerifier) {
					res.VerifierChanged = true
				}
			}
			c.metaSet("meta_updated_at", pull.Meta.UpdatedAt)
			c.metaSet("meta_device_id", pull.Meta.DeviceID)
			c.metaSet("meta_pushed_at", pull.Meta.UpdatedAt)
			res.Changed = true
		} else if cmp == 0 {
			c.metaSet("meta_pushed_at", pull.Meta.UpdatedAt)
		}
	} else if push.Meta != nil {
		c.metaSet("meta_pushed_at", push.Meta.UpdatedAt)
	}

	c.metaSet("sync_cursor", strconv.FormatInt(pull.Cursor, 10))
	c.metaSet("log_pushed_id", strconv.FormatInt(maxLogID, 10))
	return res, nil
}

func (c *Client) postSync(push model.SyncPush) (model.SyncPull, error) {
	body, err := json.Marshal(push)
	if err != nil {
		return model.SyncPull{}, err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(c.BaseURL, "/")+"/api/sync", bytes.NewReader(body))
	if err != nil {
		return model.SyncPull{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return model.SyncPull{}, fmt.Errorf("连不上服务器：%v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode == http.StatusUnauthorized {
		return model.SyncPull{}, fmt.Errorf("同步令牌不正确，请到网页版设置里重新复制")
	}
	if resp.StatusCode != http.StatusOK {
		return model.SyncPull{}, fmt.Errorf("服务器返回 %d：%s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var pull model.SyncPull
	if err := json.Unmarshal(data, &pull); err != nil {
		return model.SyncPull{}, fmt.Errorf("服务器响应解析失败：%v", err)
	}
	return pull, nil
}

// RemoteRemindCheck asks the server to run a reminder check now.
func (c *Client) RemoteRemindCheck() (string, error) {
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(c.BaseURL, "/")+"/api/remind/check", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("连不上服务器：%v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("服务器返回 %d", resp.StatusCode)
	}
	var out struct{ Message string }
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	return out.Message, nil
}
