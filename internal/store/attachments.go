package store

import (
	"database/sql"

	"xiaoguanjia/internal/model"
)

// Memo attachments on desktop. The data column holds DPAPI-protected
// bytes (see internal/secret); callers protect/unprotect. Rows are
// tombstoned (deleted=1, data cleared) so deletions sync.

type Attachment struct {
	model.AttachmentMeta
	Data  []byte // protected bytes; nil for tombstones / meta-only lists
	Dirty bool
}

func (s *Store) migrateAttachments() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS memo_attachments (
		uuid TEXT PRIMARY KEY, memo_uuid TEXT, filename TEXT, mime TEXT,
		size INTEGER, data BLOB, created_at TEXT, updated_at TEXT,
		deleted INTEGER DEFAULT 0, dirty INTEGER DEFAULT 0, device_id TEXT)`)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_att_memo ON memo_attachments(memo_uuid)`)
	return err
}

func scanAttachment(rows *sql.Rows, withData bool) (Attachment, error) {
	var a Attachment
	var del, dirty int
	var err error
	if withData {
		err = rows.Scan(&a.UUID, &a.MemoUUID, &a.Filename, &a.Mime, &a.Size, &a.Data,
			&a.CreatedAt, &a.UpdatedAt, &del, &dirty, &a.DeviceID)
	} else {
		err = rows.Scan(&a.UUID, &a.MemoUUID, &a.Filename, &a.Mime, &a.Size,
			&a.CreatedAt, &a.UpdatedAt, &del, &dirty, &a.DeviceID)
	}
	a.Deleted = del != 0
	a.Dirty = dirty != 0
	return a, err
}

const attMetaCols = `uuid, memo_uuid, filename, mime, size, created_at, updated_at, deleted, dirty, device_id`

func (s *Store) listAttachments(where string, args ...interface{}) ([]Attachment, error) {
	rows, err := s.db.Query(`SELECT `+attMetaCols+` FROM memo_attachments `+where+` ORDER BY created_at ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Attachment{}
	for rows.Next() {
		a, err := scanAttachment(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAttachmentsOfMemo returns live attachments of one memo (meta only).
func (s *Store) ListAttachmentsOfMemo(memoUUID string) ([]Attachment, error) {
	return s.listAttachments(`WHERE memo_uuid = ? AND deleted = 0`, memoUUID)
}

// ListAllAttachments returns every attachment row including tombstones.
func (s *Store) ListAllAttachments() ([]Attachment, error) {
	return s.listAttachments(``)
}

func (s *Store) CountAttachments(memoUUID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM memo_attachments WHERE memo_uuid = ? AND deleted = 0`, memoUUID).Scan(&n)
	return n, err
}

func (s *Store) GetAttachment(uuid string) (Attachment, error) {
	rows, err := s.db.Query(`SELECT uuid, memo_uuid, filename, mime, size, data, created_at, updated_at, deleted, dirty, device_id
		FROM memo_attachments WHERE uuid = ?`, uuid)
	if err != nil {
		return Attachment{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		return Attachment{}, sql.ErrNoRows
	}
	return scanAttachment(rows, true)
}

// UpsertAttachment inserts or replaces an attachment row.
func (s *Store) UpsertAttachment(a Attachment) error {
	del, dirty := 0, 0
	if a.Deleted {
		del = 1
	}
	if a.Dirty {
		dirty = 1
	}
	_, err := s.db.Exec(`INSERT INTO memo_attachments(uuid, memo_uuid, filename, mime, size, data, created_at, updated_at, deleted, dirty, device_id)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(uuid) DO UPDATE SET memo_uuid=excluded.memo_uuid, filename=excluded.filename,
			mime=excluded.mime, size=excluded.size, data=excluded.data,
			created_at=excluded.created_at, updated_at=excluded.updated_at,
			deleted=excluded.deleted, dirty=excluded.dirty, device_id=excluded.device_id`,
		a.UUID, a.MemoUUID, a.Filename, a.Mime, a.Size, a.Data,
		a.CreatedAt, a.UpdatedAt, del, dirty, a.DeviceID)
	return err
}

// DeleteAttachmentLocal tombstones an attachment and marks it for sync.
func (s *Store) DeleteAttachmentLocal(uuid string) error {
	_, err := s.db.Exec(`UPDATE memo_attachments SET deleted = 1, data = NULL, dirty = 1, updated_at = ?, device_id = ? WHERE uuid = ?`,
		model.NowStr(), s.deviceID, uuid)
	return err
}

// MarkAttachmentClean clears the dirty flag if the row has not changed
// since the given updated_at stamp.
func (s *Store) MarkAttachmentClean(uuid, updatedAt string) error {
	_, err := s.db.Exec(`UPDATE memo_attachments SET dirty = 0 WHERE uuid = ? AND updated_at = ?`, uuid, updatedAt)
	return err
}

// MemoUUIDByID resolves a local memo id to its sync UUID.
func (s *Store) MemoUUIDByID(id int64) (string, error) {
	var uuid string
	err := s.db.QueryRow(`SELECT uuid FROM memos WHERE id = ? AND deleted = 0`, id).Scan(&uuid)
	return uuid, err
}

// tombstoneAttachmentsOfMemo marks a memo's attachments deleted+dirty.
func (s *Store) tombstoneAttachmentsOfMemo(memoID int64) error {
	_, err := s.db.Exec(`UPDATE memo_attachments SET deleted = 1, data = NULL, dirty = 1, updated_at = ?, device_id = ?
		WHERE memo_uuid = (SELECT uuid FROM memos WHERE id = ?) AND deleted = 0`,
		model.NowStr(), s.deviceID, memoID)
	return err
}
