package model

import (
	"crypto/rand"
	"fmt"
	"time"
)

// Domain types shared by the desktop app (SQLite) and the server (MySQL).

type Memo struct {
	ID        int64
	UUID      string
	Title     string
	Content   string
	CreatedAt time.Time
	UpdatedAt time.Time
	Deleted   bool
	DeviceID  string
}

type VaultEntry struct {
	ID          int64
	UUID        string
	SiteName    string
	URL         string
	Username    string
	PasswordEnc string
	Notes       string
	Category    string
	Extra       string // JSON: non-secret structured fields (card type, brand, expiry, last4)
	CvvEnc      string // encrypted card security code (credit cards)
	CreatedAt   time.Time
	UpdatedAt   time.Time
	Deleted     bool
	DeviceID    string
}

// Credential categories. Unknown/empty values normalize to website.
const (
	CategoryWebsite = "website"
	CategoryBank    = "bank"
	CategoryApp     = "app"
)

func NormalizeCategory(c string) string {
	switch c {
	case CategoryBank, CategoryApp:
		return c
	default:
		return CategoryWebsite
	}
}

type Subscription struct {
	ID           int64
	UUID         string
	Name         string
	ExpiryDate   time.Time
	RemindDays   string // comma separated, e.g. "7,3,1"
	Price        string
	Notes        string
	URL          string
	Username     string
	PasswordEnc  string // encrypted with the vault key, like credential passwords
	PeriodMonths int    // renewal period for the "顺延" action; 12 = yearly
	AutoRenew    bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
	Deleted      bool
	DeviceID     string
}

// AttachmentMeta is memo attachment metadata shared by desktop, server
// and sync. File bytes travel separately (multipart upload / download),
// never inside the sync JSON.
type AttachmentMeta struct {
	UUID      string `json:"id"`
	MemoUUID  string `json:"memoId"`
	Filename  string `json:"name"`
	Mime      string `json:"mime"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"createdAtRaw"`
	UpdatedAt string `json:"updatedAt"`
	Deleted   bool   `json:"deleted"`
	DeviceID  string `json:"deviceId"`
}

// AttachmentTypes maps allowed extensions to mime types. Images are
// served inline; everything else downloads. Executables/scripts/svg
// are deliberately excluded.
var AttachmentTypes = map[string]string{
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
	".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp",
	".pdf": "application/pdf", ".txt": "text/plain", ".md": "text/markdown",
	".zip": "application/zip", ".doc": "application/msword",
	".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xls":  "application/vnd.ms-excel",
	".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".ppt":  "application/vnd.ms-powerpoint",
	".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	".csv":  "text/csv", ".json": "application/json",
	".mp3": "audio/mpeg", ".mp4": "video/mp4",
}

const (
	MaxAttachmentSize  = 10 << 20 // 10 MiB per file
	MaxAttachmentsMemo = 20
)

// ---- sync wire types ----
// Timestamps are UTC RFC3339Nano strings. Conflict resolution is
// last-write-wins on (UpdatedAt, DeviceID).

type MemoSync struct {
	UUID      string `json:"uuid"`
	Title     string `json:"title"`
	Content   string `json:"content"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
	Deleted   bool   `json:"deleted"`
	DeviceID  string `json:"deviceId"`
}

type CredSync struct {
	UUID        string `json:"uuid"`
	SiteName    string `json:"siteName"`
	URL         string `json:"url"`
	Username    string `json:"username"`
	PasswordEnc string `json:"passwordEnc"`
	Notes       string `json:"notes"`
	Category    string `json:"category"`
	Extra       string `json:"extra"`
	CvvEnc      string `json:"cvvEnc"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
	Deleted     bool   `json:"deleted"`
	DeviceID    string `json:"deviceId"`
}

type SubSync struct {
	UUID         string `json:"uuid"`
	Name         string `json:"name"`
	ExpiryDate   string `json:"expiryDate"` // 2006-01-02
	RemindDays   string `json:"remindDays"`
	Price        string `json:"price"`
	Notes        string `json:"notes"`
	URL          string `json:"url"`
	Username     string `json:"username"`
	PasswordEnc  string `json:"passwordEnc"`
	PeriodMonths int    `json:"periodMonths"`
	AutoRenew    bool   `json:"autoRenew"`
	CreatedAt    string `json:"createdAt"`
	UpdatedAt    string `json:"updatedAt"`
	Deleted      bool   `json:"deleted"`
	DeviceID     string `json:"deviceId"`
}

type ReminderLogSync struct {
	SubUUID    string `json:"subUuid"`
	ExpiryDate string `json:"expiryDate"`
	Threshold  int    `json:"threshold"`
	SentAt     string `json:"sentAt"`
	Channel    string `json:"channel"`
}

// SettingsSync is the whole settings blob. Secret values are plaintext here;
// they only travel over the authenticated (HTTPS) sync connection and are
// stored encrypted at rest on both sides (DPAPI on desktop, server key on
// the server).
type SettingsSync struct {
	Values    map[string]string `json:"values"`
	UpdatedAt string            `json:"updatedAt"`
	DeviceID  string            `json:"deviceId"`
}

type MetaSync struct {
	VaultSalt     string `json:"vaultSalt"`
	VaultVerifier string `json:"vaultVerifier"`
	UpdatedAt     string `json:"updatedAt"`
	DeviceID      string `json:"deviceId"`
}

type SyncPush struct {
	DeviceID    string            `json:"deviceId"`
	Cursor      int64             `json:"cursor"`
	Memos       []MemoSync        `json:"memos"`
	Creds       []CredSync        `json:"creds"`
	Subs        []SubSync         `json:"subs"`
	Settings    *SettingsSync     `json:"settings,omitempty"`
	Meta        *MetaSync         `json:"meta,omitempty"`
	ReminderLog []ReminderLogSync `json:"reminderLog"`
}

type SyncPull struct {
	Cursor      int64             `json:"cursor"`
	Memos       []MemoSync        `json:"memos"`
	Creds       []CredSync        `json:"creds"`
	Subs        []SubSync         `json:"subs"`
	Settings    *SettingsSync     `json:"settings,omitempty"`
	Meta        *MetaSync         `json:"meta,omitempty"`
	ReminderLog []ReminderLogSync `json:"reminderLog"`
}

// ---- helpers ----

func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func NowStr() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func ParseTime(s string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// NormalizePeriodMonths defaults invalid periods to one year.
func NormalizePeriodMonths(m int) int {
	if m <= 0 {
		return 12
	}
	return m
}

// AddMonthsClamp adds calendar months, clamping the day to the target
// month's length (Jan 31 + 1 month = Feb 28).
func AddMonthsClamp(t time.Time, months int) time.Time {
	y, mo, d := t.Date()
	total := int(mo) - 1 + months
	y += total / 12
	mo = time.Month(total%12 + 1)
	// last day of target month
	last := time.Date(y, mo+1, 0, 0, 0, 0, 0, t.Location()).Day()
	if d > last {
		d = last
	}
	return time.Date(y, mo, d, 0, 0, 0, 0, t.Location())
}

// NextExpiry advances an expiry date by one renewal period, repeating
// until the result is after today (so a long-lapsed subscription lands
// in the future, keeping its anniversary day). Dates are compared as
// calendar dates, independent of timezones.
func NextExpiry(expiry time.Time, periodMonths int, today time.Time) time.Time {
	periodMonths = NormalizePeriodMonths(periodMonths)
	ey, em, ed := expiry.Date()
	ty, tm, td := today.Date()
	next := AddMonthsClamp(time.Date(ey, em, ed, 0, 0, 0, 0, time.UTC), periodMonths)
	for {
		ny, nm, nd := next.Date()
		if ny > ty || (ny == ty && (nm > tm || (nm == tm && nd > td))) {
			break
		}
		next = AddMonthsClamp(next, periodMonths)
	}
	return next
}

// CompareVersions returns 1 if (aUpdated,aDevice) is newer than
// (bUpdated,bDevice), -1 if older, 0 if equal.
func CompareVersions(aUpdated, aDevice, bUpdated, bDevice string) int {
	ta, tb := ParseTime(aUpdated), ParseTime(bUpdated)
	if ta.After(tb) {
		return 1
	}
	if ta.Before(tb) {
		return -1
	}
	if aDevice > bDevice {
		return 1
	}
	if aDevice < bDevice {
		return -1
	}
	return 0
}
