package syncclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strings"
	"time"

	"xiaoguanjia/internal/model"
	"xiaoguanjia/internal/secret"
	"xiaoguanjia/internal/store"
)

// Attachment sync: metadata reconciliation against GET /api/attachments
// (includes tombstones), file bytes via the attachment endpoints.
// Last-write-wins on (updatedAt, deviceId), same as other entities.
// Local file bytes are DPAPI-protected in the store.

var errMemoNotOnServer = fmt.Errorf("memo not on server")

type attMetaWire struct {
	model.AttachmentMeta
	IsImage bool `json:"isImage"`
}

func (c *Client) attHTTP() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 120 * time.Second}
}

func (c *Client) attRequest(method, path string, body io.Reader, contentType string) (*http.Response, error) {
	req, err := http.NewRequest(method, strings.TrimRight(c.BaseURL, "/")+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return c.attHTTP().Do(req)
}

// syncAttachments pushes dirty local attachments and pulls remote
// changes. Returns whether local data changed.
func (c *Client) syncAttachments() (bool, error) {
	resp, err := c.attRequest(http.MethodGet, "/api/attachments", nil, "")
	if err != nil {
		return false, fmt.Errorf("附件同步连不上服务器：%v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode == http.StatusUnauthorized {
		return false, fmt.Errorf("同步令牌不正确，请到网页版设置里重新复制")
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("附件同步服务器返回 %d", resp.StatusCode)
	}
	var remote []attMetaWire
	if err := json.Unmarshal(data, &remote); err != nil {
		return false, fmt.Errorf("附件同步响应解析失败：%v", err)
	}
	remoteByUUID := map[string]model.AttachmentMeta{}
	for _, r := range remote {
		remoteByUUID[r.UUID] = r.AttachmentMeta
	}
	local, err := c.Store.ListAllAttachments()
	if err != nil {
		return false, err
	}
	localByUUID := map[string]store.Attachment{}
	for _, a := range local {
		localByUUID[a.UUID] = a
	}

	changed := false

	// Push dirty local rows (unless a newer remote version wins).
	for _, a := range local {
		if !a.Dirty {
			continue
		}
		if r, ok := remoteByUUID[a.UUID]; ok &&
			model.CompareVersions(r.UpdatedAt, r.DeviceID, a.UpdatedAt, a.DeviceID) > 0 {
			continue // remote newer; pull phase applies it
		}
		if a.Deleted {
			if err := c.pushDelete(a); err != nil {
				return changed, err
			}
		} else {
			applied, err := c.pushUpload(a)
			if err == errMemoNotOnServer {
				continue // stay dirty, retry next round
			}
			if err != nil {
				return changed, err
			}
			if applied != nil && applied.Deleted {
				// Server had a newer tombstone; accept it locally.
				if err := c.applyRemoteTombstone(*applied); err != nil {
					return changed, err
				}
				changed = true
				continue
			}
		}
		if err := c.Store.MarkAttachmentClean(a.UUID, a.UpdatedAt); err != nil {
			return changed, err
		}
	}

	// Pull remote rows that are missing locally or newer.
	for _, r := range remote {
		m := r.AttachmentMeta
		l, ok := localByUUID[m.UUID]
		if ok && model.CompareVersions(m.UpdatedAt, m.DeviceID, l.UpdatedAt, l.DeviceID) <= 0 {
			continue
		}
		if m.Deleted {
			if !ok {
				// Record the tombstone so a stale local copy from
				// another path cannot resurrect it.
				if err := c.Store.UpsertAttachment(store.Attachment{AttachmentMeta: m}); err != nil {
					return changed, err
				}
			} else if err := c.applyRemoteTombstone(m); err != nil {
				return changed, err
			}
			changed = true
			continue
		}
		if err := c.pullDownload(m); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

func (c *Client) applyRemoteTombstone(m model.AttachmentMeta) error {
	m.Deleted = true
	return c.Store.UpsertAttachment(store.Attachment{AttachmentMeta: m})
}

func (c *Client) pushDelete(a store.Attachment) error {
	req, err := http.NewRequest(http.MethodDelete,
		strings.TrimRight(c.BaseURL, "/")+"/api/attachments/"+a.UUID, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("X-Updated-At", a.UpdatedAt)
	req.Header.Set("X-Device-Id", a.DeviceID)
	resp, err := c.attHTTP().Do(req)
	if err != nil {
		return fmt.Errorf("附件删除同步失败：%v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("附件删除同步服务器返回 %d", resp.StatusCode)
	}
	return nil
}

// pushUpload uploads one attachment. It returns the server's meta when
// the server kept a different (newer) version, else nil.
func (c *Client) pushUpload(a store.Attachment) (*model.AttachmentMeta, error) {
	full, err := c.Store.GetAttachment(a.UUID)
	if err != nil {
		return nil, err
	}
	plain, err := secret.Unprotect(full.Data)
	if err != nil {
		return nil, fmt.Errorf("附件「%s」本地解密失败", a.Filename)
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range map[string]string{
		"uuid": a.UUID, "updatedAt": a.UpdatedAt,
		"deviceId": a.DeviceID, "createdAt": a.CreatedAt,
	} {
		_ = mw.WriteField(k, v)
	}
	hdr := make(textproto.MIMEHeader)
	hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`,
		strings.ReplaceAll(a.Filename, `"`, "")))
	hdr.Set("Content-Type", a.Mime)
	part, err := mw.CreatePart(hdr)
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(plain); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	resp, err := c.attRequest(http.MethodPost,
		"/api/memos/"+a.MemoUUID+"/attachments", &buf, mw.FormDataContentType())
	if err != nil {
		return nil, fmt.Errorf("附件上传失败：%v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		// Memo not on server yet (deleted or not pushed); keep dirty
		// and retry next round instead of failing the whole sync.
		return nil, errMemoNotOnServer
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("附件「%s」上传失败（%d）：%s", a.Filename, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var wire attMetaWire
	if err := json.Unmarshal(data, &wire); err == nil && wire.Deleted {
		m := wire.AttachmentMeta
		return &m, nil
	}
	return nil, nil
}

func (c *Client) pullDownload(m model.AttachmentMeta) error {
	resp, err := c.attRequest(http.MethodGet, "/api/attachments/"+m.UUID, nil, "")
	if err != nil {
		return fmt.Errorf("附件下载失败：%v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, model.MaxAttachmentSize+1))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("附件「%s」下载失败（%d）", m.Filename, resp.StatusCode)
	}
	protected, err := secret.Protect(data)
	if err != nil {
		return err
	}
	return c.Store.UpsertAttachment(store.Attachment{AttachmentMeta: m, Data: protected})
}
