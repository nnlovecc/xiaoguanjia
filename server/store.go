package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"xiaoguanjia/internal/model"
)

type ServerStore struct {
	db *sql.DB
}

func OpenMySQL(dsn string) (*ServerStore, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(10)
	db.SetConnMaxLifetime(5 * time.Minute)
	s := &ServerStore{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *ServerStore) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS memos (
			uuid VARCHAR(36) PRIMARY KEY,
			title TEXT, content MEDIUMTEXT,
			created_at VARCHAR(40), updated_at VARCHAR(40),
			deleted TINYINT DEFAULT 0, device_id VARCHAR(64) DEFAULT '',
			seq BIGINT DEFAULT 0, INDEX idx_memos_seq (seq)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS vault_entries (
			uuid VARCHAR(36) PRIMARY KEY,
			site_name VARCHAR(255), url TEXT, username VARCHAR(255),
			password_enc TEXT, notes TEXT, category VARCHAR(16) NOT NULL DEFAULT 'website',
			extra TEXT, cvv_enc TEXT,
			created_at VARCHAR(40), updated_at VARCHAR(40),
			deleted TINYINT DEFAULT 0, device_id VARCHAR(64) DEFAULT '',
			seq BIGINT DEFAULT 0, INDEX idx_vault_seq (seq)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS subscriptions (
			uuid VARCHAR(36) PRIMARY KEY,
			name VARCHAR(255), expiry_date VARCHAR(10), remind_days VARCHAR(100),
			price VARCHAR(100), notes TEXT, auto_renew TINYINT DEFAULT 0,
			url TEXT, username VARCHAR(255), password_enc TEXT,
			created_at VARCHAR(40), updated_at VARCHAR(40),
			deleted TINYINT DEFAULT 0, device_id VARCHAR(64) DEFAULT '',
			seq BIGINT DEFAULT 0, INDEX idx_subs_seq (seq)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS reminder_log (
			sub_uuid VARCHAR(36), expiry_date VARCHAR(10), threshold_days INT,
			sent_at VARCHAR(40), channel VARCHAR(100), seq BIGINT DEFAULT 0,
			PRIMARY KEY (sub_uuid, expiry_date, threshold_days),
			INDEX idx_rlog_seq (seq)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS sync_blobs (
			name VARCHAR(32) PRIMARY KEY,
			data MEDIUMTEXT, updated_at VARCHAR(40), device_id VARCHAR(64) DEFAULT '',
			seq BIGINT DEFAULT 0
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS sync_counter (id INT PRIMARY KEY, seq BIGINT) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`INSERT IGNORE INTO sync_counter(id, seq) VALUES(1, 0)`,
		`CREATE TABLE IF NOT EXISTS kv (k VARCHAR(64) PRIMARY KEY, v TEXT) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS sessions (token_hash CHAR(64) PRIMARY KEY, expires_at BIGINT) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS memo_attachments (
			uuid VARCHAR(36) PRIMARY KEY,
			memo_uuid VARCHAR(36), filename VARCHAR(255), mime VARCHAR(100),
			size BIGINT, data LONGBLOB, created_at VARCHAR(40),
			INDEX idx_att_memo (memo_uuid)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	// Column additions for existing installs.
	if err := s.addColumnIfMissing("vault_entries", "category", "VARCHAR(16) NOT NULL DEFAULT 'website'"); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if err := s.addColumnIfMissing("vault_entries", "extra", "TEXT"); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if err := s.addColumnIfMissing("vault_entries", "cvv_enc", "TEXT"); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if err := s.addColumnIfMissing("subscriptions", "url", "TEXT"); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if err := s.addColumnIfMissing("subscriptions", "username", "VARCHAR(255)"); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if err := s.addColumnIfMissing("subscriptions", "password_enc", "TEXT"); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if err := s.addColumnIfMissing("subscriptions", "period_months", "INT NOT NULL DEFAULT 12"); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	// Attachment sync columns (desktop sync; tombstones propagate deletes).
	for col, def := range map[string]string{
		"updated_at": "VARCHAR(40) DEFAULT ''",
		"deleted":    "TINYINT DEFAULT 0",
		"device_id":  "VARCHAR(64) DEFAULT ''",
	} {
		if err := s.addColumnIfMissing("memo_attachments", col, def); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	return nil
}

func (s *ServerStore) addColumnIfMissing(table, column, def string) error {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?`, table, column).Scan(&n)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, def))
	return err
}

func (s *ServerStore) nextSeq(tx *sql.Tx) (int64, error) {
	if _, err := tx.Exec(`UPDATE sync_counter SET seq = seq + 1 WHERE id = 1`); err != nil {
		return 0, err
	}
	var seq int64
	err := tx.QueryRow(`SELECT seq FROM sync_counter WHERE id = 1`).Scan(&seq)
	return seq, err
}

func (s *ServerStore) currentSeq() (int64, error) {
	var seq int64
	err := s.db.QueryRow(`SELECT seq FROM sync_counter WHERE id = 1`).Scan(&seq)
	return seq, err
}

// ---- kv ----

func (s *ServerStore) GetKV(key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow(`SELECT v FROM kv WHERE k = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return v, err == nil, err
}

func (s *ServerStore) SetKV(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO kv(k, v) VALUES(?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)`, key, value)
	return err
}

// ---- sessions ----

func (s *ServerStore) CreateSession(tokenHash string, expiresAt int64) error {
	_, err := s.db.Exec(`INSERT INTO sessions(token_hash, expires_at) VALUES(?, ?) ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at)`, tokenHash, expiresAt)
	return err
}

func (s *ServerStore) SessionValid(tokenHash string) bool {
	var exp int64
	err := s.db.QueryRow(`SELECT expires_at FROM sessions WHERE token_hash = ?`, tokenHash).Scan(&exp)
	return err == nil && exp > time.Now().Unix()
}

func (s *ServerStore) DeleteSession(tokenHash string) {
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
}

// ---- sync merge ----

// ApplyPush merges a client push with last-write-wins, then returns
// everything changed since the client's cursor.
func (s *ServerStore) ApplyPush(push model.SyncPush) (model.SyncPull, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return model.SyncPull{}, err
	}
	defer tx.Rollback()

	for _, m := range push.Memos {
		if err := s.mergeMemo(tx, m); err != nil {
			return model.SyncPull{}, err
		}
	}
	for _, c := range push.Creds {
		if err := s.mergeCred(tx, c); err != nil {
			return model.SyncPull{}, err
		}
	}
	for _, sub := range push.Subs {
		if err := s.mergeSub(tx, sub); err != nil {
			return model.SyncPull{}, err
		}
	}
	if push.Settings != nil {
		if err := s.mergeBlob(tx, "settings", push.Settings.UpdatedAt, push.Settings.DeviceID, push.Settings); err != nil {
			return model.SyncPull{}, err
		}
	}
	if push.Meta != nil {
		if err := s.mergeBlob(tx, "meta", push.Meta.UpdatedAt, push.Meta.DeviceID, push.Meta); err != nil {
			return model.SyncPull{}, err
		}
	}
	for _, r := range push.ReminderLog {
		seq, err := s.nextSeq(tx)
		if err != nil {
			return model.SyncPull{}, err
		}
		if _, err := tx.Exec(`INSERT IGNORE INTO reminder_log(sub_uuid, expiry_date, threshold_days, sent_at, channel, seq) VALUES(?, ?, ?, ?, ?, ?)`,
			r.SubUUID, r.ExpiryDate, r.Threshold, r.SentAt, r.Channel, seq); err != nil {
			return model.SyncPull{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return model.SyncPull{}, err
	}
	return s.PullSince(push.Cursor)
}

func (s *ServerStore) mergeMemo(tx *sql.Tx, m model.MemoSync) error {
	var exUpdated, exDevice string
	err := tx.QueryRow(`SELECT updated_at, device_id FROM memos WHERE uuid = ?`, m.UUID).Scan(&exUpdated, &exDevice)
	if err == sql.ErrNoRows {
		seq, err := s.nextSeq(tx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO memos(uuid, title, content, created_at, updated_at, deleted, device_id, seq) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			m.UUID, m.Title, m.Content, m.CreatedAt, m.UpdatedAt, boolInt(m.Deleted), m.DeviceID, seq)
		return err
	}
	if err != nil {
		return err
	}
	if model.CompareVersions(m.UpdatedAt, m.DeviceID, exUpdated, exDevice) <= 0 {
		return nil
	}
	seq, err := s.nextSeq(tx)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE memos SET title = ?, content = ?, created_at = ?, updated_at = ?, deleted = ?, device_id = ?, seq = ? WHERE uuid = ?`,
		m.Title, m.Content, m.CreatedAt, m.UpdatedAt, boolInt(m.Deleted), m.DeviceID, seq, m.UUID)
	return err
}

func (s *ServerStore) mergeCred(tx *sql.Tx, c model.CredSync) error {
	var exUpdated, exDevice string
	err := tx.QueryRow(`SELECT updated_at, device_id FROM vault_entries WHERE uuid = ?`, c.UUID).Scan(&exUpdated, &exDevice)
	if err == sql.ErrNoRows {
		seq, err := s.nextSeq(tx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO vault_entries(uuid, site_name, url, username, password_enc, notes, category, extra, cvv_enc, created_at, updated_at, deleted, device_id, seq) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.UUID, c.SiteName, c.URL, c.Username, c.PasswordEnc, c.Notes, model.NormalizeCategory(c.Category), c.Extra, c.CvvEnc, c.CreatedAt, c.UpdatedAt, boolInt(c.Deleted), c.DeviceID, seq)
		return err
	}
	if err != nil {
		return err
	}
	if model.CompareVersions(c.UpdatedAt, c.DeviceID, exUpdated, exDevice) <= 0 {
		return nil
	}
	seq, err := s.nextSeq(tx)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE vault_entries SET site_name = ?, url = ?, username = ?, password_enc = ?, notes = ?, category = ?, extra = ?, cvv_enc = ?, created_at = ?, updated_at = ?, deleted = ?, device_id = ?, seq = ? WHERE uuid = ?`,
		c.SiteName, c.URL, c.Username, c.PasswordEnc, c.Notes, model.NormalizeCategory(c.Category), c.Extra, c.CvvEnc, c.CreatedAt, c.UpdatedAt, boolInt(c.Deleted), c.DeviceID, seq, c.UUID)
	return err
}

func (s *ServerStore) mergeSub(tx *sql.Tx, sub model.SubSync) error {
	var exUpdated, exDevice string
	err := tx.QueryRow(`SELECT updated_at, device_id FROM subscriptions WHERE uuid = ?`, sub.UUID).Scan(&exUpdated, &exDevice)
	if err == sql.ErrNoRows {
		seq, err := s.nextSeq(tx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO subscriptions(uuid, name, expiry_date, remind_days, price, notes, url, username, password_enc, period_months, auto_renew, created_at, updated_at, deleted, device_id, seq) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sub.UUID, sub.Name, sub.ExpiryDate, sub.RemindDays, sub.Price, sub.Notes, sub.URL, sub.Username, sub.PasswordEnc, model.NormalizePeriodMonths(sub.PeriodMonths), boolInt(sub.AutoRenew), sub.CreatedAt, sub.UpdatedAt, boolInt(sub.Deleted), sub.DeviceID, seq)
		return err
	}
	if err != nil {
		return err
	}
	if model.CompareVersions(sub.UpdatedAt, sub.DeviceID, exUpdated, exDevice) <= 0 {
		return nil
	}
	seq, err := s.nextSeq(tx)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE subscriptions SET name = ?, expiry_date = ?, remind_days = ?, price = ?, notes = ?, url = ?, username = ?, password_enc = ?, period_months = ?, auto_renew = ?, created_at = ?, updated_at = ?, deleted = ?, device_id = ?, seq = ? WHERE uuid = ?`,
		sub.Name, sub.ExpiryDate, sub.RemindDays, sub.Price, sub.Notes, sub.URL, sub.Username, sub.PasswordEnc, model.NormalizePeriodMonths(sub.PeriodMonths), boolInt(sub.AutoRenew), sub.CreatedAt, sub.UpdatedAt, boolInt(sub.Deleted), sub.DeviceID, seq, sub.UUID)
	return err
}

func (s *ServerStore) mergeBlob(tx *sql.Tx, name, updatedAt, deviceID string, payload interface{}) error {
	var exUpdated, exDevice string
	err := tx.QueryRow(`SELECT updated_at, device_id FROM sync_blobs WHERE name = ?`, name).Scan(&exUpdated, &exDevice)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil && model.CompareVersions(updatedAt, deviceID, exUpdated, exDevice) <= 0 {
		return nil
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if name == "settings" {
		enc, err := encryptBlob(string(data))
		if err != nil {
			return err
		}
		data = []byte(enc)
	}
	seq, err := s.nextSeq(tx)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO sync_blobs(name, data, updated_at, device_id, seq) VALUES(?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE data = VALUES(data), updated_at = VALUES(updated_at), device_id = VALUES(device_id), seq = VALUES(seq)`,
		name, string(data), updatedAt, deviceID, seq)
	return err
}

func (s *ServerStore) PullSince(cursor int64) (model.SyncPull, error) {
	pull := model.SyncPull{Memos: []model.MemoSync{}, Creds: []model.CredSync{}, Subs: []model.SubSync{}, ReminderLog: []model.ReminderLogSync{}}

	rows, err := s.db.Query(`SELECT uuid, title, content, created_at, updated_at, deleted, device_id FROM memos WHERE seq > ? ORDER BY seq ASC`, cursor)
	if err != nil {
		return pull, err
	}
	for rows.Next() {
		var m model.MemoSync
		var del int
		if err := rows.Scan(&m.UUID, &m.Title, &m.Content, &m.CreatedAt, &m.UpdatedAt, &del, &m.DeviceID); err != nil {
			rows.Close()
			return pull, err
		}
		m.Deleted = del != 0
		pull.Memos = append(pull.Memos, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return pull, err
	}

	rows, err = s.db.Query(`SELECT uuid, site_name, url, username, password_enc, notes, category, extra, cvv_enc, created_at, updated_at, deleted, device_id FROM vault_entries WHERE seq > ? ORDER BY seq ASC`, cursor)
	if err != nil {
		return pull, err
	}
	for rows.Next() {
		var c model.CredSync
		var del int
		if err := rows.Scan(&c.UUID, &c.SiteName, &c.URL, &c.Username, &c.PasswordEnc, &c.Notes, &c.Category, &c.Extra, &c.CvvEnc, &c.CreatedAt, &c.UpdatedAt, &del, &c.DeviceID); err != nil {
			rows.Close()
			return pull, err
		}
		c.Category = model.NormalizeCategory(c.Category)
		c.Deleted = del != 0
		pull.Creds = append(pull.Creds, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return pull, err
	}

	rows, err = s.db.Query(`SELECT uuid, name, expiry_date, remind_days, price, notes, url, username, password_enc, period_months, auto_renew, created_at, updated_at, deleted, device_id FROM subscriptions WHERE seq > ? ORDER BY seq ASC`, cursor)
	if err != nil {
		return pull, err
	}
	for rows.Next() {
		var sub model.SubSync
		var ar, del int
		if err := rows.Scan(&sub.UUID, &sub.Name, &sub.ExpiryDate, &sub.RemindDays, &sub.Price, &sub.Notes, &sub.URL, &sub.Username, &sub.PasswordEnc, &sub.PeriodMonths, &ar, &sub.CreatedAt, &sub.UpdatedAt, &del, &sub.DeviceID); err != nil {
			rows.Close()
			return pull, err
		}
		sub.AutoRenew = ar != 0
		sub.Deleted = del != 0
		pull.Subs = append(pull.Subs, sub)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return pull, err
	}

	rows, err = s.db.Query(`SELECT sub_uuid, expiry_date, threshold_days, sent_at, channel FROM reminder_log WHERE seq > ? ORDER BY seq ASC`, cursor)
	if err != nil {
		return pull, err
	}
	for rows.Next() {
		var r model.ReminderLogSync
		if err := rows.Scan(&r.SubUUID, &r.ExpiryDate, &r.Threshold, &r.SentAt, &r.Channel); err != nil {
			rows.Close()
			return pull, err
		}
		pull.ReminderLog = append(pull.ReminderLog, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return pull, err
	}

	if settings, err := s.getSettingsBlobSince(cursor); err != nil {
		return pull, err
	} else if settings != nil {
		pull.Settings = settings
	}
	if meta, err := s.getMetaBlobSince(cursor); err != nil {
		return pull, err
	} else if meta != nil {
		pull.Meta = meta
	}

	cur, err := s.currentSeq()
	if err != nil {
		return pull, err
	}
	pull.Cursor = cur
	return pull, nil
}

func (s *ServerStore) getSettingsBlobSince(cursor int64) (*model.SettingsSync, error) {
	var data, updatedAt, deviceID string
	var seq int64
	err := s.db.QueryRow(`SELECT data, updated_at, device_id, seq FROM sync_blobs WHERE name = 'settings'`).Scan(&data, &updatedAt, &deviceID, &seq)
	if err == sql.ErrNoRows || seq <= cursor {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	plain, err := decryptBlob(data)
	if err != nil {
		// server_secret changed or blob corrupted: treat settings as unset
		// so sync of other data keeps working; user can re-save settings.
		log.Printf("settings blob decrypt failed (server_secret changed?): %v", err)
		return nil, nil
	}
	var out model.SettingsSync
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return nil, err
	}
	out.UpdatedAt = updatedAt
	out.DeviceID = deviceID
	return &out, nil
}

func (s *ServerStore) getMetaBlobSince(cursor int64) (*model.MetaSync, error) {
	var data, updatedAt, deviceID string
	var seq int64
	err := s.db.QueryRow(`SELECT data, updated_at, device_id, seq FROM sync_blobs WHERE name = 'meta'`).Scan(&data, &updatedAt, &deviceID, &seq)
	if err == sql.ErrNoRows || seq <= cursor {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out model.MetaSync
	if err := json.Unmarshal([]byte(data), &out); err != nil {
		return nil, err
	}
	out.UpdatedAt = updatedAt
	out.DeviceID = deviceID
	return &out, nil
}

// GetSettings returns the current settings blob (nil if never set).
func (s *ServerStore) GetSettings() (*model.SettingsSync, error) {
	return s.getSettingsBlobSince(-1)
}

// SaveSettings stores a settings blob as a web-originated change.
func (s *ServerStore) SaveSettings(values map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	blob := model.SettingsSync{Values: values, UpdatedAt: model.NowStr(), DeviceID: "web"}
	// Web save always wins over stored blob (explicit user action).
	var exUpdated, exDevice string
	err = tx.QueryRow(`SELECT updated_at, device_id FROM sync_blobs WHERE name = 'settings'`).Scan(&exUpdated, &exDevice)
	if err == nil {
		// Ensure strictly newer than existing.
		if model.CompareVersions(blob.UpdatedAt, blob.DeviceID, exUpdated, exDevice) <= 0 {
			blob.UpdatedAt = model.ParseTime(exUpdated).Add(time.Millisecond).UTC().Format(time.RFC3339Nano)
		}
	}
	if err := s.mergeBlob(tx, "settings", blob.UpdatedAt, blob.DeviceID, &blob); err != nil {
		return err
	}
	return tx.Commit()
}

// GetMeta returns the current vault meta blob (nil if vault not set up).
func (s *ServerStore) GetMeta() (*model.MetaSync, error) {
	return s.getMetaBlobSince(-1)
}

// ---- web CRUD (single-row upserts via merge) ----

func (s *ServerStore) UpsertMemo(m model.MemoSync) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.mergeMemo(tx, m); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *ServerStore) UpsertCred(c model.CredSync) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.mergeCred(tx, c); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *ServerStore) UpsertSub(sub model.SubSync) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.mergeSub(tx, sub); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveVaultMeta stores vault meta and optionally re-encrypted creds and
// subs (master password change), all as web-originated changes.
func (s *ServerStore) SaveVaultMeta(meta model.MetaSync, creds []model.CredSync, subs []model.SubSync) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.mergeBlob(tx, "meta", meta.UpdatedAt, meta.DeviceID, &meta); err != nil {
		return err
	}
	for _, c := range creds {
		if err := s.mergeCred(tx, c); err != nil {
			return err
		}
	}
	for _, sub := range subs {
		if err := s.mergeSub(tx, sub); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *ServerStore) ListMemos() ([]model.MemoSync, error) {
	rows, err := s.db.Query(`SELECT uuid, title, content, created_at, updated_at, deleted, device_id FROM memos WHERE deleted = 0 ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.MemoSync{}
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

func (s *ServerStore) ListCreds() ([]model.CredSync, error) {
	rows, err := s.db.Query(`SELECT uuid, site_name, url, username, password_enc, notes, category, extra, cvv_enc, created_at, updated_at, deleted, device_id FROM vault_entries WHERE deleted = 0 ORDER BY site_name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.CredSync{}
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

func (s *ServerStore) ListSubSync() ([]model.SubSync, error) {
	rows, err := s.db.Query(`SELECT uuid, name, expiry_date, remind_days, price, notes, url, username, password_enc, period_months, auto_renew, created_at, updated_at, deleted, device_id FROM subscriptions WHERE deleted = 0 ORDER BY expiry_date ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.SubSync{}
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

// ---- remind.Store implementation ----

func (s *ServerStore) ListSubs() ([]model.Subscription, error) {
	syncs, err := s.ListSubSync()
	if err != nil {
		return nil, err
	}
	out := make([]model.Subscription, 0, len(syncs))
	for _, ss := range syncs {
		exp, _ := time.Parse("2006-01-02", ss.ExpiryDate)
		out = append(out, model.Subscription{
			UUID: ss.UUID, Name: ss.Name, ExpiryDate: exp,
			RemindDays: ss.RemindDays, Price: ss.Price, Notes: ss.Notes,
			URL: ss.URL, Username: ss.Username, PasswordEnc: ss.PasswordEnc,
			PeriodMonths: ss.PeriodMonths,
			AutoRenew:    ss.AutoRenew, Deleted: ss.Deleted, DeviceID: ss.DeviceID,
		})
	}
	return out, nil
}

func (s *ServerStore) ReminderSent(subUUID, expiryDate string, threshold int) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM reminder_log WHERE sub_uuid = ? AND expiry_date = ? AND threshold_days = ?`, subUUID, expiryDate, threshold).Scan(&n)
	return n > 0, err
}

func (s *ServerStore) LogReminder(subUUID, expiryDate string, threshold int, channel string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	seq, err := s.nextSeq(tx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT IGNORE INTO reminder_log(sub_uuid, expiry_date, threshold_days, sent_at, channel, seq) VALUES(?, ?, ?, ?, ?, ?)`,
		subUUID, expiryDate, threshold, model.NowStr(), channel, seq); err != nil {
		return err
	}
	return tx.Commit()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---- memo attachments ----

type AttachmentMeta = model.AttachmentMeta

const attCols = `uuid, memo_uuid, filename, mime, size, created_at, updated_at, deleted, device_id`

func scanAttMeta(rows interface{ Scan(...interface{}) error }) (AttachmentMeta, error) {
	var a AttachmentMeta
	var del int
	err := rows.Scan(&a.UUID, &a.MemoUUID, &a.Filename, &a.Mime, &a.Size, &a.CreatedAt, &a.UpdatedAt, &del, &a.DeviceID)
	a.Deleted = del != 0
	if a.UpdatedAt == "" {
		a.UpdatedAt = a.CreatedAt
	}
	return a, err
}

func (s *ServerStore) MemoExists(uuid string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM memos WHERE uuid = ? AND deleted = 0`, uuid).Scan(&n)
	return n > 0, err
}

func (s *ServerStore) CountAttachments(memoUUID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM memo_attachments WHERE memo_uuid = ? AND deleted = 0`, memoUUID).Scan(&n)
	return n, err
}

// UpsertAttachment inserts or replaces an attachment (desktop sync
// uploads carry a client UUID and may repeat).
func (s *ServerStore) UpsertAttachment(meta AttachmentMeta, encData []byte) error {
	if meta.UpdatedAt == "" {
		meta.UpdatedAt = meta.CreatedAt
	}
	_, err := s.db.Exec(`INSERT INTO memo_attachments(uuid, memo_uuid, filename, mime, size, data, created_at, updated_at, deleted, device_id)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
		ON DUPLICATE KEY UPDATE memo_uuid=VALUES(memo_uuid), filename=VALUES(filename),
			mime=VALUES(mime), size=VALUES(size), data=VALUES(data),
			created_at=VALUES(created_at), updated_at=VALUES(updated_at),
			deleted=0, device_id=VALUES(device_id)`,
		meta.UUID, meta.MemoUUID, meta.Filename, meta.Mime, meta.Size, encData,
		meta.CreatedAt, meta.UpdatedAt, meta.DeviceID)
	return err
}

func (s *ServerStore) listAttachments(where string, args ...interface{}) ([]AttachmentMeta, error) {
	rows, err := s.db.Query(`SELECT `+attCols+` FROM memo_attachments `+where+` ORDER BY created_at ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttachmentMeta{}
	for rows.Next() {
		a, err := scanAttMeta(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *ServerStore) ListAttachments(memoUUID string) ([]AttachmentMeta, error) {
	return s.listAttachments(`WHERE memo_uuid = ? AND deleted = 0`, memoUUID)
}

// ListAllAttachmentMeta groups live attachment metadata by memo.
func (s *ServerStore) ListAllAttachmentMeta() (map[string][]AttachmentMeta, error) {
	list, err := s.listAttachments(`WHERE deleted = 0`)
	if err != nil {
		return nil, err
	}
	out := map[string][]AttachmentMeta{}
	for _, a := range list {
		out[a.MemoUUID] = append(out[a.MemoUUID], a)
	}
	return out, nil
}

// ListAllAttachmentsSync returns all attachment metadata including
// tombstones, for desktop sync reconciliation.
func (s *ServerStore) ListAllAttachmentsSync() ([]AttachmentMeta, error) {
	return s.listAttachments(``)
}

// GetAttachmentMeta returns metadata including tombstones.
func (s *ServerStore) GetAttachmentMeta(uuid string) (AttachmentMeta, error) {
	return scanAttMeta(s.db.QueryRow(`SELECT `+attCols+` FROM memo_attachments WHERE uuid = ?`, uuid))
}

func (s *ServerStore) GetAttachment(uuid string) (AttachmentMeta, []byte, error) {
	var a AttachmentMeta
	var data []byte
	var del int
	err := s.db.QueryRow(`SELECT `+attCols+`, data FROM memo_attachments WHERE uuid = ? AND deleted = 0`, uuid).
		Scan(&a.UUID, &a.MemoUUID, &a.Filename, &a.Mime, &a.Size, &a.CreatedAt, &a.UpdatedAt, &del, &a.DeviceID, &data)
	if a.UpdatedAt == "" {
		a.UpdatedAt = a.CreatedAt
	}
	return a, data, err
}

// DeleteAttachment tombstones an attachment so the deletion syncs to
// desktop clients. updatedAt/deviceID come from the deleting client
// when available (sync LWW); empty means stamp now.
func (s *ServerStore) DeleteAttachment(uuid, updatedAt, deviceID string) error {
	if updatedAt == "" {
		updatedAt = model.NowStr()
	}
	_, err := s.db.Exec(`UPDATE memo_attachments SET deleted = 1, data = NULL, updated_at = ?, device_id = ? WHERE uuid = ?`,
		updatedAt, deviceID, uuid)
	return err
}

func (s *ServerStore) DeleteAttachmentsOfMemo(memoUUID string) error {
	_, err := s.db.Exec(`UPDATE memo_attachments SET deleted = 1, data = NULL, updated_at = ? WHERE memo_uuid = ? AND deleted = 0`,
		model.NowStr(), memoUUID)
	return err
}
