package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"xiaoguanjia/internal/model"
	"xiaoguanjia/internal/secret"
	"xiaoguanjia/internal/store"
)

// Desktop memo attachments: stored locally (DPAPI-protected) and
// synced with the server via the sync token, so they work offline
// and appear in the web version after sync.

type AttachmentDTO struct {
	ID        string `json:"id"`
	MemoID    string `json:"memoId"`
	Name      string `json:"name"`
	Mime      string `json:"mime"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"createdAt"`
	IsImage   bool   `json:"isImage"`
}

func attachmentDTOFromMeta(m model.AttachmentMeta) AttachmentDTO {
	return AttachmentDTO{
		ID: m.UUID, MemoID: m.MemoUUID, Name: m.Filename, Mime: m.Mime,
		Size: m.Size, CreatedAt: model.ParseTime(m.CreatedAt).Local().Format("2006-01-02 15:04"),
		IsImage: strings.HasPrefix(m.Mime, "image/"),
	}
}

// UploadAttachment adds a file (base64 from the frontend) to a memo.
func (a *App) UploadAttachment(memoID int64, filename, base64Data string) (AttachmentDTO, error) {
	memoUUID, err := a.store.MemoUUIDByID(memoID)
	if err != nil {
		return AttachmentDTO{}, fmt.Errorf("备忘不存在，请先保存备忘再添加附件")
	}
	count, err := a.store.CountAttachments(memoUUID)
	if err != nil {
		return AttachmentDTO{}, err
	}
	if count >= model.MaxAttachmentsMemo {
		return AttachmentDTO{}, fmt.Errorf("每条备忘最多 %d 个附件", model.MaxAttachmentsMemo)
	}
	data, err := base64.StdEncoding.DecodeString(base64Data)
	if err != nil {
		return AttachmentDTO{}, fmt.Errorf("文件读取失败")
	}
	if len(data) == 0 {
		return AttachmentDTO{}, fmt.Errorf("文件是空的")
	}
	if len(data) > model.MaxAttachmentSize {
		return AttachmentDTO{}, fmt.Errorf("单个附件上限 10MB")
	}
	name := filepath.Base(filename)
	ext := strings.ToLower(filepath.Ext(name))
	mime, ok := model.AttachmentTypes[ext]
	if !ok {
		return AttachmentDTO{}, fmt.Errorf("不支持的文件类型（支持图片、PDF、Office 文档、txt/md/csv/json、zip、mp3/mp4）")
	}
	if strings.HasPrefix(mime, "image/") {
		if sniffed := http.DetectContentType(data); !strings.HasPrefix(sniffed, "image/") {
			return AttachmentDTO{}, fmt.Errorf("图片文件内容不正确")
		} else {
			mime = sniffed
		}
	}
	protected, err := secret.Protect(data)
	if err != nil {
		return AttachmentDTO{}, err
	}
	now := model.NowStr()
	att := store.Attachment{
		AttachmentMeta: model.AttachmentMeta{
			UUID: model.NewUUID(), MemoUUID: memoUUID, Filename: name,
			Mime: mime, Size: int64(len(data)),
			CreatedAt: now, UpdatedAt: now, DeviceID: a.deviceID,
		},
		Data: protected, Dirty: true,
	}
	if err := a.store.UpsertAttachment(att); err != nil {
		return AttachmentDTO{}, err
	}
	a.scheduleSync()
	return attachmentDTOFromMeta(att.AttachmentMeta), nil
}

func (a *App) DeleteAttachment(uuid string) error {
	if err := a.store.DeleteAttachmentLocal(uuid); err != nil {
		return err
	}
	a.scheduleSync()
	return nil
}

// GetAttachmentData returns a data URI for inline preview.
func (a *App) GetAttachmentData(uuid string) (string, error) {
	att, err := a.store.GetAttachment(uuid)
	if err != nil || att.Deleted {
		return "", fmt.Errorf("附件不存在")
	}
	plain, err := secret.Unprotect(att.Data)
	if err != nil {
		return "", fmt.Errorf("附件解密失败")
	}
	return "data:" + att.Mime + ";base64," + base64.StdEncoding.EncodeToString(plain), nil
}

// DownloadAttachment saves the file via a native save dialog.
// Returns the saved path, or "" if the user cancelled.
func (a *App) DownloadAttachment(uuid string) (string, error) {
	att, err := a.store.GetAttachment(uuid)
	if err != nil || att.Deleted {
		return "", fmt.Errorf("附件不存在")
	}
	plain, err := secret.Unprotect(att.Data)
	if err != nil {
		return "", fmt.Errorf("附件解密失败")
	}
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "保存附件",
		DefaultFilename: att.Filename,
	})
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", nil
	}
	if err := os.WriteFile(path, plain, 0o644); err != nil {
		return "", err
	}
	return path, nil
}
