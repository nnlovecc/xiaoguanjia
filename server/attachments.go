package main

import (
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"xiaoguanjia/internal/model"
)

// Memo attachments, shared by web (session auth) and desktop sync
// (Bearer sync token). File bytes are stored encrypted at rest with
// the server key; metadata in memo_attachments with tombstones so
// deletions sync both ways.

const (
	maxAttachmentSize  = model.MaxAttachmentSize
	maxAttachmentsMemo = model.MaxAttachmentsMemo
)

var attachmentTypes = model.AttachmentTypes

// requireSessionOrToken allows web session or desktop sync token.
func (srv *Server) requireSessionOrToken(w http.ResponseWriter, r *http.Request) bool {
	if srv.sessionAuthed(r) || srv.tokenAuthed(r) {
		return true
	}
	writeErr(w, http.StatusUnauthorized, "未登录或登录已过期")
	return false
}

func attachmentDTO(a AttachmentMeta) map[string]interface{} {
	updated := a.UpdatedAt
	if updated == "" {
		updated = a.CreatedAt
	}
	return map[string]interface{}{
		"id": a.UUID, "memoId": a.MemoUUID, "name": a.Filename,
		"mime": a.Mime, "size": a.Size, "createdAt": formatDisplayTime(a.CreatedAt),
		"createdAtRaw": a.CreatedAt, "updatedAt": updated,
		"deleted": a.Deleted, "deviceId": a.DeviceID,
		"isImage": strings.HasPrefix(a.Mime, "image/"),
	}
}

func (srv *Server) handleUploadAttachment(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSessionOrToken(w, r) {
		return
	}
	memoUUID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/memos/"), "/attachments")
	if memoUUID == "" || strings.Contains(memoUUID, "/") {
		writeErr(w, 400, "备忘不存在")
		return
	}
	exists, err := srv.store.MemoExists(memoUUID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !exists {
		writeErr(w, 404, "备忘不存在，请先保存备忘再添加附件")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAttachmentSize+(1<<20))
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		writeErr(w, 400, "文件太大或上传格式不正确（单个附件上限 10MB）")
		return
	}
	// Desktop sync uploads carry the client UUID + version stamps so
	// re-uploads are idempotent and a newer tombstone wins.
	clientUUID := strings.TrimSpace(r.FormValue("uuid"))
	updatedAt := strings.TrimSpace(r.FormValue("updatedAt"))
	deviceID := strings.TrimSpace(r.FormValue("deviceId"))
	createdAt := strings.TrimSpace(r.FormValue("createdAt"))
	if clientUUID != "" {
		if existing, err := srv.store.GetAttachmentMeta(clientUUID); err == nil {
			existingUpdated := existing.UpdatedAt
			if existingUpdated == "" {
				existingUpdated = existing.CreatedAt
			}
			if model.CompareVersions(existingUpdated, existing.DeviceID, updatedAt, deviceID) >= 0 {
				// Server already has this version or a newer one
				// (possibly a tombstone): return it, change nothing.
				writeJSON(w, 200, attachmentDTO(existing))
				return
			}
		}
	} else {
		count, err := srv.store.CountAttachments(memoUUID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if count >= maxAttachmentsMemo {
			writeErr(w, 400, fmt.Sprintf("每条备忘最多 %d 个附件", maxAttachmentsMemo))
			return
		}
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "没有收到文件")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxAttachmentSize+1))
	if err != nil {
		writeErr(w, 400, "读取文件失败")
		return
	}
	if len(data) == 0 {
		writeErr(w, 400, "文件是空的")
		return
	}
	if len(data) > maxAttachmentSize {
		writeErr(w, 400, "单个附件上限 10MB")
		return
	}
	name := filepath.Base(header.Filename)
	ext := strings.ToLower(filepath.Ext(name))
	mime, ok := attachmentTypes[ext]
	if !ok {
		writeErr(w, 400, "不支持的文件类型（支持图片、PDF、Office 文档、txt/md/csv/json、zip、mp3/mp4）")
		return
	}
	// Images must really be images.
	if strings.HasPrefix(mime, "image/") {
		if sniffed := http.DetectContentType(data); !strings.HasPrefix(sniffed, "image/") {
			writeErr(w, 400, "图片文件内容不正确")
			return
		} else {
			mime = sniffed
		}
	}
	enc, err := encryptBytes(data)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	now := model.NowStr()
	if createdAt == "" {
		createdAt = now
	}
	if updatedAt == "" {
		updatedAt = now
	}
	uuid := clientUUID
	if uuid == "" {
		uuid = model.NewUUID()
	}
	meta := AttachmentMeta{
		UUID: uuid, MemoUUID: memoUUID, Filename: name,
		Mime: mime, Size: int64(len(data)),
		CreatedAt: createdAt, UpdatedAt: updatedAt, DeviceID: deviceID,
	}
	if err := srv.store.UpsertAttachment(meta, enc); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, attachmentDTO(meta))
}

func (srv *Server) handleListAttachments(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSessionOrToken(w, r) {
		return
	}
	memoUUID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/memos/"), "/attachments")
	list, err := srv.store.ListAttachments(memoUUID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := []map[string]interface{}{}
	for _, a := range list {
		out = append(out, attachmentDTO(a))
	}
	writeJSON(w, 200, out)
}

// handleListAllAttachmentsSync returns all attachment metadata
// including tombstones, for desktop sync reconciliation.
func (srv *Server) handleListAllAttachmentsSync(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSessionOrToken(w, r) {
		return
	}
	list, err := srv.store.ListAllAttachmentsSync()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := []map[string]interface{}{}
	for _, a := range list {
		out = append(out, attachmentDTO(a))
	}
	writeJSON(w, 200, out)
}

func (srv *Server) handleDownloadAttachment(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSessionOrToken(w, r) {
		return
	}
	uuid := strings.TrimPrefix(r.URL.Path, "/api/attachments/")
	meta, enc, err := srv.store.GetAttachment(uuid)
	if err != nil {
		writeErr(w, 404, "附件不存在")
		return
	}
	data, err := decryptBytes(enc)
	if err != nil {
		writeErr(w, 500, "附件解密失败")
		return
	}
	disposition := "attachment"
	if strings.HasPrefix(meta.Mime, "image/") && r.URL.Query().Get("download") != "1" {
		disposition = "inline"
	}
	w.Header().Set("Content-Type", meta.Mime)
	w.Header().Set("Content-Disposition", fmt.Sprintf("%s; filename*=UTF-8''%s", disposition, urlEscapeFilename(meta.Filename)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "private, max-age=86400")
	_, _ = w.Write(data)
}

func urlEscapeFilename(name string) string {
	var b strings.Builder
	for _, c := range []byte(name) {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func (srv *Server) handleDeleteAttachment(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSessionOrToken(w, r) {
		return
	}
	uuid := strings.TrimPrefix(r.URL.Path, "/api/attachments/")
	// Desktop sync passes its version stamps for LWW.
	updatedAt := r.Header.Get("X-Updated-At")
	deviceID := r.Header.Get("X-Device-Id")
	if updatedAt != "" {
		if existing, err := srv.store.GetAttachmentMeta(uuid); err == nil && !existing.Deleted {
			existingUpdated := existing.UpdatedAt
			if existingUpdated == "" {
				existingUpdated = existing.CreatedAt
			}
			if model.CompareVersions(existingUpdated, existing.DeviceID, updatedAt, deviceID) > 0 {
				// A newer live version exists; deletion loses.
				writeJSON(w, 200, attachmentDTO(existing))
				return
			}
		}
	}
	if err := srv.store.DeleteAttachment(uuid, updatedAt, deviceID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
