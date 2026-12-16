package store

import (
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite"

	"xiaoguanjia/internal/model"
)

// Type aliases so existing code keeps working.
type Memo = model.Memo
type VaultEntry = model.VaultEntry
type Subscription = model.Subscription

const dateLayout = "2006-01-02"

type Store struct {
	db       *sql.DB
	deviceID string
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// SetDeviceID sets the id stamped on locally modified rows (for sync LWW).
func (s *Store) SetDeviceID(id string) { s.deviceID = id }

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)`,
		`CREATE TABLE IF NOT EXISTS memos (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, content TEXT, created_at TEXT, updated_at TEXT)`,
		`CREATE TABLE IF NOT EXISTS vault_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, site_name TEXT, url TEXT, username TEXT, password_enc TEXT, notes TEXT, created_at TEXT, updated_at TEXT)`,
		`CREATE TABLE IF NOT EXISTS subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, expiry_date TEXT, remind_days TEXT, price TEXT, notes TEXT, auto_renew INTEGER, created_at TEXT)`,
		`CREATE TABLE IF NOT EXISTS reminder_log (id INTEGER PRIMARY KEY AUTOINCREMENT, subscription_id INTEGER, expiry_date TEXT, threshold_days INTEGER, sent_at TEXT, channel TEXT)`,
		`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	// Sync columns (added in the sync upgrade; safe on existing DBs).
	adds := []struct{ table, col, def string }{
		{"memos", "uuid", "TEXT"},
		{"memos", "deleted", "INTEGER DEFAULT 0"},
		{"memos", "dirty", "INTEGER DEFAULT 0"},
		{"memos", "device_id", "TEXT DEFAULT ''"},
		{"vault_entries", "uuid", "TEXT"},
		{"vault_entries", "deleted", "INTEGER DEFAULT 0"},
		{"vault_entries", "dirty", "INTEGER DEFAULT 0"},
		{"vault_entries", "device_id", "TEXT DEFAULT ''"},
		{"vault_entries", "category", "TEXT DEFAULT 'website'"},
		{"vault_entries", "extra", "TEXT DEFAULT ''"},
		{"vault_entries", "cvv_enc", "TEXT DEFAULT ''"},
		{"subscriptions", "uuid", "TEXT"},
		{"subscriptions", "updated_at", "TEXT"},
		{"subscriptions", "deleted", "INTEGER DEFAULT 0"},
		{"subscriptions", "dirty", "INTEGER DEFAULT 0"},
		{"subscriptions", "device_id", "TEXT DEFAULT ''"},
		{"subscriptions", "url", "TEXT DEFAULT ''"},
		{"subscriptions", "username", "TEXT DEFAULT ''"},
		{"subscriptions", "password_enc", "TEXT DEFAULT ''"},
		{"subscriptions", "period_months", "INTEGER DEFAULT 12"},
		{"reminder_log", "sub_uuid", "TEXT"},
	}
	for _, a := range adds {
		if err := s.addColumnIfMissing(a.table, a.col, a.def); err != nil {
			return err
		}
	}
	idx := []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_memos_uuid ON memos(uuid)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_vault_uuid ON vault_entries(uuid)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_subs_uuid ON subscriptions(uuid)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_rlog_unique ON reminder_log(sub_uuid, expiry_date, threshold_days)`,
	}
	for _, q := range idx {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate index: %w", err)
		}
	}
	if err := s.migrateAttachments(); err != nil {
		return err
	}
	return s.backfill()
}

func (s *Store) addColumnIfMissing(table, col, def string) error {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull int
		var dflt interface{}
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == col {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, col, def))
	return err
}

func (s *Store) backfill() error {
	for _, table := range []string{"memos", "vault_entries", "subscriptions"} {
		rows, err := s.db.Query(fmt.Sprintf(`SELECT id FROM %s WHERE uuid IS NULL OR uuid = ''`, table))
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := s.db.Exec(fmt.Sprintf(`UPDATE %s SET uuid = ?, dirty = 1 WHERE id = ?`, table), model.NewUUID(), id); err != nil {
				return err
			}
		}
	}
	if _, err := s.db.Exec(`UPDATE subscriptions SET updated_at = created_at WHERE updated_at IS NULL OR updated_at = ''`); err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE reminder_log SET sub_uuid = (SELECT uuid FROM subscriptions WHERE subscriptions.id = reminder_log.subscription_id) WHERE sub_uuid IS NULL OR sub_uuid = ''`); err != nil {
		return err
	}
	return nil
}

// ---- meta / settings ----

func (s *Store) GetMeta(key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return v, err == nil, err
}

func (s *Store) SetMeta(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) GetSetting(key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return v, err == nil, err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// ---- memos ----

func (s *Store) ListMemos() ([]Memo, error) {
	rows, err := s.db.Query(`SELECT id, uuid, title, content, created_at, updated_at, deleted, device_id FROM memos WHERE deleted = 0 ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Memo
	for rows.Next() {
		var m Memo
		var ca, ua string
		var del int
		if err := rows.Scan(&m.ID, &m.UUID, &m.Title, &m.Content, &ca, &ua, &del, &m.DeviceID); err != nil {
			return nil, err
		}
		m.CreatedAt = model.ParseTime(ca)
		m.UpdatedAt = model.ParseTime(ua)
		m.Deleted = del != 0
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) AddMemo(title, content string) (int64, error) {
	now := model.NowStr()
	res, err := s.db.Exec(`INSERT INTO memos(uuid, title, content, created_at, updated_at, deleted, dirty, device_id) VALUES(?, ?, ?, ?, ?, 0, 1, ?)`,
		model.NewUUID(), title, content, now, now, s.deviceID)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdateMemo(id int64, title, content string) error {
	_, err := s.db.Exec(`UPDATE memos SET title = ?, content = ?, updated_at = ?, dirty = 1, device_id = ? WHERE id = ?`,
		title, content, model.NowStr(), s.deviceID, id)
	return err
}

func (s *Store) DeleteMemo(id int64) error {
	if err := s.tombstoneAttachmentsOfMemo(id); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE memos SET deleted = 1, dirty = 1, updated_at = ?, device_id = ? WHERE id = ?`,
		model.NowStr(), s.deviceID, id)
	return err
}

// ---- vault ----

func (s *Store) ListVault() ([]VaultEntry, error) {
	rows, err := s.db.Query(`SELECT id, uuid, site_name, url, username, password_enc, notes, category, extra, cvv_enc, created_at, updated_at, deleted, device_id FROM vault_entries WHERE deleted = 0 ORDER BY site_name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VaultEntry
	for rows.Next() {
		var e VaultEntry
		var ca, ua string
		var del int
		if err := rows.Scan(&e.ID, &e.UUID, &e.SiteName, &e.URL, &e.Username, &e.PasswordEnc, &e.Notes, &e.Category, &e.Extra, &e.CvvEnc, &ca, &ua, &del, &e.DeviceID); err != nil {
			return nil, err
		}
		e.Category = model.NormalizeCategory(e.Category)
		e.CreatedAt = model.ParseTime(ca)
		e.UpdatedAt = model.ParseTime(ua)
		e.Deleted = del != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) AddVault(e VaultEntry) (int64, error) {
	now := model.NowStr()
	res, err := s.db.Exec(`INSERT INTO vault_entries(uuid, site_name, url, username, password_enc, notes, category, extra, cvv_enc, created_at, updated_at, deleted, dirty, device_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?)`,
		model.NewUUID(), e.SiteName, e.URL, e.Username, e.PasswordEnc, e.Notes, model.NormalizeCategory(e.Category), e.Extra, e.CvvEnc, now, now, s.deviceID)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdateVault(e VaultEntry) error {
	_, err := s.db.Exec(`UPDATE vault_entries SET site_name = ?, url = ?, username = ?, password_enc = ?, notes = ?, category = ?, extra = ?, cvv_enc = ?, updated_at = ?, dirty = 1, device_id = ? WHERE id = ?`,
		e.SiteName, e.URL, e.Username, e.PasswordEnc, e.Notes, model.NormalizeCategory(e.Category), e.Extra, e.CvvEnc, model.NowStr(), s.deviceID, e.ID)
	return err
}

func (s *Store) DeleteVault(id int64) error {
	_, err := s.db.Exec(`UPDATE vault_entries SET deleted = 1, dirty = 1, updated_at = ?, device_id = ? WHERE id = ?`,
		model.NowStr(), s.deviceID, id)
	return err
}

// ---- subscriptions ----

func (s *Store) ListSubs() ([]Subscription, error) {
	rows, err := s.db.Query(`SELECT id, uuid, name, expiry_date, remind_days, price, notes, url, username, password_enc, period_months, auto_renew, created_at, updated_at, deleted, device_id FROM subscriptions WHERE deleted = 0 ORDER BY expiry_date ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Subscription
	for rows.Next() {
		var sub Subscription
		var ed, ca, ua string
		var ar, del int
		if err := rows.Scan(&sub.ID, &sub.UUID, &sub.Name, &ed, &sub.RemindDays, &sub.Price, &sub.Notes, &sub.URL, &sub.Username, &sub.PasswordEnc, &sub.PeriodMonths, &ar, &ca, &ua, &del, &sub.DeviceID); err != nil {
			return nil, err
		}
		sub.ExpiryDate, _ = time.Parse(dateLayout, ed)
		sub.CreatedAt = model.ParseTime(ca)
		sub.UpdatedAt = model.ParseTime(ua)
		sub.AutoRenew = ar != 0
		sub.Deleted = del != 0
		out = append(out, sub)
	}
	return out, rows.Err()
}

func (s *Store) AddSub(sub Subscription) (int64, error) {
	now := model.NowStr()
	res, err := s.db.Exec(`INSERT INTO subscriptions(uuid, name, expiry_date, remind_days, price, notes, url, username, password_enc, period_months, auto_renew, created_at, updated_at, deleted, dirty, device_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?)`,
		model.NewUUID(), sub.Name, sub.ExpiryDate.Format(dateLayout), sub.RemindDays, sub.Price, sub.Notes, sub.URL, sub.Username, sub.PasswordEnc, model.NormalizePeriodMonths(sub.PeriodMonths), boolInt(sub.AutoRenew), now, now, s.deviceID)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdateSub(sub Subscription) error {
	_, err := s.db.Exec(`UPDATE subscriptions SET name = ?, expiry_date = ?, remind_days = ?, price = ?, notes = ?, url = ?, username = ?, password_enc = ?, period_months = ?, auto_renew = ?, updated_at = ?, dirty = 1, device_id = ? WHERE id = ?`,
		sub.Name, sub.ExpiryDate.Format(dateLayout), sub.RemindDays, sub.Price, sub.Notes, sub.URL, sub.Username, sub.PasswordEnc, model.NormalizePeriodMonths(sub.PeriodMonths), boolInt(sub.AutoRenew), model.NowStr(), s.deviceID, sub.ID)
	return err
}

func (s *Store) DeleteSub(id int64) error {
	_, err := s.db.Exec(`UPDATE subscriptions SET deleted = 1, dirty = 1, updated_at = ?, device_id = ? WHERE id = ?`,
		model.NowStr(), s.deviceID, id)
	return err
}

// RenewSub advances the expiry date by one renewal period (repeating
// until it lands in the future) and returns the new expiry date.
func (s *Store) RenewSub(id int64) (string, error) {
	var ed string
	var period int
	err := s.db.QueryRow(`SELECT expiry_date, period_months FROM subscriptions WHERE id = ? AND deleted = 0`, id).Scan(&ed, &period)
	if err != nil {
		return "", err
	}
	exp, err := time.Parse(dateLayout, ed)
	if err != nil {
		return "", err
	}
	next := model.NextExpiry(exp, period, time.Now())
	if _, err := s.db.Exec(`UPDATE subscriptions SET expiry_date = ?, updated_at = ?, dirty = 1, device_id = ? WHERE id = ?`,
		next.Format(dateLayout), model.NowStr(), s.deviceID, id); err != nil {
		return "", err
	}
	return next.Format(dateLayout), nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---- reminder log (keyed by subscription UUID for cross-device dedupe) ----

func (s *Store) ReminderSent(subUUID, expiryDate string, threshold int) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM reminder_log WHERE sub_uuid = ? AND expiry_date = ? AND threshold_days = ?`, subUUID, expiryDate, threshold).Scan(&n)
	return n > 0, err
}

func (s *Store) LogReminder(subUUID, expiryDate string, threshold int, channel string) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO reminder_log(subscription_id, sub_uuid, expiry_date, threshold_days, sent_at, channel) VALUES(0, ?, ?, ?, ?, ?)`,
		subUUID, expiryDate, threshold, model.NowStr(), channel)
	return err
}

// ---- sync support ----

func (s *Store) DirtyMemos() ([]model.MemoSync, error) {
	rows, err := s.db.Query(`SELECT uuid, title, content, created_at, updated_at, deleted, device_id FROM memos WHERE dirty = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.MemoSync
	for rows.Next() {
		var m model.MemoSync
		var del int
		if err := rows.Scan(&m.UUID, &m.Title, &m.Content, &m.CreatedAt, &m.UpdatedAt, &del, &m.DeviceID); err != nil {
			return nil, err
		}
		m.Deleted = del != 0
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) DirtyCreds() ([]model.CredSync, error) {
	rows, err := s.db.Query(`SELECT uuid, site_name, url, username, password_enc, notes, category, extra, cvv_enc, created_at, updated_at, deleted, device_id FROM vault_entries WHERE dirty = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CredSync
	for rows.Next() {
		var c model.CredSync
		var del int
		if err := rows.Scan(&c.UUID, &c.SiteName, &c.URL, &c.Username, &c.PasswordEnc, &c.Notes, &c.Category, &c.Extra, &c.CvvEnc, &c.CreatedAt, &c.UpdatedAt, &del, &c.DeviceID); err != nil {
			return nil, err
		}
		c.Category = model.NormalizeCategory(c.Category)
		c.Deleted = del != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) DirtySubs() ([]model.SubSync, error) {
	rows, err := s.db.Query(`SELECT uuid, name, expiry_date, remind_days, price, notes, url, username, password_enc, period_months, auto_renew, created_at, updated_at, deleted, device_id FROM subscriptions WHERE dirty = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.SubSync
	for rows.Next() {
		var sub model.SubSync
		var ar, del int
		if err := rows.Scan(&sub.UUID, &sub.Name, &sub.ExpiryDate, &sub.RemindDays, &sub.Price, &sub.Notes, &sub.URL, &sub.Username, &sub.PasswordEnc, &sub.PeriodMonths, &ar, &sub.CreatedAt, &sub.UpdatedAt, &del, &sub.DeviceID); err != nil {
			return nil, err
		}
		sub.AutoRenew = ar != 0
		sub.Deleted = del != 0
		out = append(out, sub)
	}
	return out, rows.Err()
}

// ApplyMemoSync merges server rows locally with last-write-wins.
// Returns true if any local row changed.
func (s *Store) ApplyMemoSync(rows []model.MemoSync) (bool, error) {
	changed := false
	for _, r := range rows {
		var localUpdated, localDevice string
		var localDirty int
		err := s.db.QueryRow(`SELECT updated_at, device_id, dirty FROM memos WHERE uuid = ?`, r.UUID).Scan(&localUpdated, &localDevice, &localDirty)
		if err == sql.ErrNoRows {
			if _, err := s.db.Exec(`INSERT INTO memos(uuid, title, content, created_at, updated_at, deleted, dirty, device_id) VALUES(?, ?, ?, ?, ?, ?, 0, ?)`,
				r.UUID, r.Title, r.Content, r.CreatedAt, r.UpdatedAt, boolInt(r.Deleted), r.DeviceID); err != nil {
				return changed, err
			}
			changed = true
			continue
		}
		if err != nil {
			return changed, err
		}
		cmp := model.CompareVersions(r.UpdatedAt, r.DeviceID, localUpdated, localDevice)
		if cmp > 0 {
			if _, err := s.db.Exec(`UPDATE memos SET title = ?, content = ?, created_at = ?, updated_at = ?, deleted = ?, dirty = 0, device_id = ? WHERE uuid = ?`,
				r.Title, r.Content, r.CreatedAt, r.UpdatedAt, boolInt(r.Deleted), r.DeviceID, r.UUID); err != nil {
				return changed, err
			}
			changed = true
		} else if cmp == 0 && localDirty != 0 {
			if _, err := s.db.Exec(`UPDATE memos SET dirty = 0 WHERE uuid = ?`, r.UUID); err != nil {
				return changed, err
			}
		}
	}
	return changed, nil
}

func (s *Store) ApplyCredSync(rows []model.CredSync) (bool, error) {
	changed := false
	for _, r := range rows {
		var localUpdated, localDevice string
		var localDirty int
		err := s.db.QueryRow(`SELECT updated_at, device_id, dirty FROM vault_entries WHERE uuid = ?`, r.UUID).Scan(&localUpdated, &localDevice, &localDirty)
		if err == sql.ErrNoRows {
			if _, err := s.db.Exec(`INSERT INTO vault_entries(uuid, site_name, url, username, password_enc, notes, category, extra, cvv_enc, created_at, updated_at, deleted, dirty, device_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
				r.UUID, r.SiteName, r.URL, r.Username, r.PasswordEnc, r.Notes, model.NormalizeCategory(r.Category), r.Extra, r.CvvEnc, r.CreatedAt, r.UpdatedAt, boolInt(r.Deleted), r.DeviceID); err != nil {
				return changed, err
			}
			changed = true
			continue
		}
		if err != nil {
			return changed, err
		}
		cmp := model.CompareVersions(r.UpdatedAt, r.DeviceID, localUpdated, localDevice)
		if cmp > 0 {
			if _, err := s.db.Exec(`UPDATE vault_entries SET site_name = ?, url = ?, username = ?, password_enc = ?, notes = ?, category = ?, extra = ?, cvv_enc = ?, created_at = ?, updated_at = ?, deleted = ?, dirty = 0, device_id = ? WHERE uuid = ?`,
				r.SiteName, r.URL, r.Username, r.PasswordEnc, r.Notes, model.NormalizeCategory(r.Category), r.Extra, r.CvvEnc, r.CreatedAt, r.UpdatedAt, boolInt(r.Deleted), r.DeviceID, r.UUID); err != nil {
				return changed, err
			}
			changed = true
		} else if cmp == 0 && localDirty != 0 {
			if _, err := s.db.Exec(`UPDATE vault_entries SET dirty = 0 WHERE uuid = ?`, r.UUID); err != nil {
				return changed, err
			}
		}
	}
	return changed, nil
}

func (s *Store) ApplySubSync(rows []model.SubSync) (bool, error) {
	changed := false
	for _, r := range rows {
		var localUpdated, localDevice string
		var localDirty int
		err := s.db.QueryRow(`SELECT updated_at, device_id, dirty FROM subscriptions WHERE uuid = ?`, r.UUID).Scan(&localUpdated, &localDevice, &localDirty)
		if err == sql.ErrNoRows {
			if _, err := s.db.Exec(`INSERT INTO subscriptions(uuid, name, expiry_date, remind_days, price, notes, url, username, password_enc, period_months, auto_renew, created_at, updated_at, deleted, dirty, device_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
				r.UUID, r.Name, r.ExpiryDate, r.RemindDays, r.Price, r.Notes, r.URL, r.Username, r.PasswordEnc, model.NormalizePeriodMonths(r.PeriodMonths), boolInt(r.AutoRenew), r.CreatedAt, r.UpdatedAt, boolInt(r.Deleted), r.DeviceID); err != nil {
				return changed, err
			}
			changed = true
			continue
		}
		if err != nil {
			return changed, err
		}
		cmp := model.CompareVersions(r.UpdatedAt, r.DeviceID, localUpdated, localDevice)
		if cmp > 0 {
			if _, err := s.db.Exec(`UPDATE subscriptions SET name = ?, expiry_date = ?, remind_days = ?, price = ?, notes = ?, url = ?, username = ?, password_enc = ?, period_months = ?, auto_renew = ?, created_at = ?, updated_at = ?, deleted = ?, dirty = 0, device_id = ? WHERE uuid = ?`,
				r.Name, r.ExpiryDate, r.RemindDays, r.Price, r.Notes, r.URL, r.Username, r.PasswordEnc, model.NormalizePeriodMonths(r.PeriodMonths), boolInt(r.AutoRenew), r.CreatedAt, r.UpdatedAt, boolInt(r.Deleted), r.DeviceID, r.UUID); err != nil {
				return changed, err
			}
			changed = true
		} else if cmp == 0 && localDirty != 0 {
			if _, err := s.db.Exec(`UPDATE subscriptions SET dirty = 0 WHERE uuid = ?`, r.UUID); err != nil {
				return changed, err
			}
		}
	}
	return changed, nil
}

// ListReminderLogSince returns log rows with id > afterID (for push),
// plus the max id seen.
func (s *Store) ListReminderLogSince(afterID int64) ([]model.ReminderLogSync, int64, error) {
	rows, err := s.db.Query(`SELECT id, sub_uuid, expiry_date, threshold_days, sent_at, channel FROM reminder_log WHERE id > ? AND sub_uuid IS NOT NULL AND sub_uuid != '' ORDER BY id ASC`, afterID)
	if err != nil {
		return nil, afterID, err
	}
	defer rows.Close()
	var out []model.ReminderLogSync
	maxID := afterID
	for rows.Next() {
		var id int64
		var r model.ReminderLogSync
		if err := rows.Scan(&id, &r.SubUUID, &r.ExpiryDate, &r.Threshold, &r.SentAt, &r.Channel); err != nil {
			return nil, afterID, err
		}
		out = append(out, r)
		if id > maxID {
			maxID = id
		}
	}
	return out, maxID, rows.Err()
}

// ApplyReminderLog inserts pulled log rows, ignoring duplicates.
func (s *Store) ApplyReminderLog(rows []model.ReminderLogSync) error {
	for _, r := range rows {
		if _, err := s.db.Exec(`INSERT OR IGNORE INTO reminder_log(subscription_id, sub_uuid, expiry_date, threshold_days, sent_at, channel) VALUES(0, ?, ?, ?, ?, ?)`,
			r.SubUUID, r.ExpiryDate, r.Threshold, r.SentAt, r.Channel); err != nil {
			return err
		}
	}
	return nil
}

// MarkAllDirty flags every row for re-upload (used when the sync server changes).
func (s *Store) MarkAllDirty() error {
	for _, table := range []string{"memos", "vault_entries", "subscriptions", "memo_attachments"} {
		if _, err := s.db.Exec(fmt.Sprintf(`UPDATE %s SET dirty = 1`, table)); err != nil {
			return err
		}
	}
	return nil
}
