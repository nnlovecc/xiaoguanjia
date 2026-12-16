package syncclient

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"xiaoguanjia/internal/model"
	"xiaoguanjia/internal/secret"
	"xiaoguanjia/internal/store"
)

// fakeAttServer emulates the attachment endpoints + empty /api/sync.
type fakeAttServer struct {
	mu   sync.Mutex
	atts map[string]model.AttachmentMeta
	data map[string][]byte
}

func (f *fakeAttServer) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/api/sync":
		var push model.SyncPush
		_ = json.NewDecoder(r.Body).Decode(&push)
		_ = json.NewEncoder(w).Encode(model.SyncPull{Cursor: push.Cursor,
			Memos: []model.MemoSync{}, Creds: []model.CredSync{},
			Subs: []model.SubSync{}, ReminderLog: []model.ReminderLogSync{}})
	case r.URL.Path == "/api/attachments" && r.Method == http.MethodGet:
		out := []map[string]interface{}{}
		for _, a := range f.atts {
			out = append(out, map[string]interface{}{
				"id": a.UUID, "memoId": a.MemoUUID, "name": a.Filename,
				"mime": a.Mime, "size": a.Size, "createdAtRaw": a.CreatedAt,
				"updatedAt": a.UpdatedAt, "deleted": a.Deleted, "deviceId": a.DeviceID,
			})
		}
		_ = json.NewEncoder(w).Encode(out)
	case strings.HasPrefix(r.URL.Path, "/api/memos/") && r.Method == http.MethodPost:
		memoUUID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/memos/"), "/attachments")
		_ = r.ParseMultipartForm(1 << 20)
		file, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, "no file", 400)
			return
		}
		defer file.Close()
		data, _ := io.ReadAll(file)
		meta := model.AttachmentMeta{
			UUID: r.FormValue("uuid"), MemoUUID: memoUUID, Filename: header.Filename,
			Mime: "image/png", Size: int64(len(data)),
			CreatedAt: r.FormValue("createdAt"), UpdatedAt: r.FormValue("updatedAt"),
			DeviceID: r.FormValue("deviceId"),
		}
		f.atts[meta.UUID] = meta
		f.data[meta.UUID] = data
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": meta.UUID, "deleted": false})
	case strings.HasPrefix(r.URL.Path, "/api/attachments/") && r.Method == http.MethodGet:
		uuid := strings.TrimPrefix(r.URL.Path, "/api/attachments/")
		data, ok := f.data[uuid]
		if !ok {
			http.Error(w, "not found", 404)
			return
		}
		_, _ = w.Write(data)
	case strings.HasPrefix(r.URL.Path, "/api/attachments/") && r.Method == http.MethodDelete:
		uuid := strings.TrimPrefix(r.URL.Path, "/api/attachments/")
		if a, ok := f.atts[uuid]; ok {
			a.Deleted = true
			a.UpdatedAt = r.Header.Get("X-Updated-At")
			a.DeviceID = r.Header.Get("X-Device-Id")
			f.atts[uuid] = a
			delete(f.data, uuid)
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	default:
		http.Error(w, "unexpected "+r.URL.Path, 404)
	}
}

func TestAttachmentSyncRoundtrip(t *testing.T) {
	fake := &fakeAttServer{atts: map[string]model.AttachmentMeta{}, data: map[string][]byte{}}
	ts := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer ts.Close()

	open := func(name, dev string) (*store.Store, *Client) {
		st, err := store.Open(filepath.Join(t.TempDir(), name))
		if err != nil {
			t.Fatal(err)
		}
		st.SetDeviceID(dev)
		return st, &Client{Store: st, BaseURL: ts.URL, Token: "tok", DeviceID: dev}
	}
	stA, clientA := open("a.db", "dev-a")
	stB, clientB := open("b.db", "dev-b")

	// A creates a memo attachment locally (dirty), syncs up.
	plain := []byte("\x89PNG fake image bytes")
	protected, _ := secret.Protect(plain)
	now := model.NowStr()
	att := store.Attachment{
		AttachmentMeta: model.AttachmentMeta{
			UUID: model.NewUUID(), MemoUUID: "memo-1", Filename: "图.png",
			Mime: "image/png", Size: int64(len(plain)),
			CreatedAt: now, UpdatedAt: now, DeviceID: "dev-a",
		},
		Data: protected, Dirty: true,
	}
	if err := stA.UpsertAttachment(att); err != nil {
		t.Fatal(err)
	}
	if _, err := clientA.Sync(); err != nil {
		t.Fatal(err)
	}
	if got := fake.data[att.UUID]; string(got) != string(plain) {
		t.Fatalf("server data mismatch: %q", got)
	}
	if rows, _ := stA.ListAllAttachments(); len(rows) != 1 || rows[0].Dirty {
		t.Fatalf("A row should be clean: %+v", rows)
	}

	// B syncs down and gets the file.
	if _, err := clientB.Sync(); err != nil {
		t.Fatal(err)
	}
	gotB, err := stB.GetAttachment(att.UUID)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := secret.Unprotect(gotB.Data)
	if err != nil || string(dec) != string(plain) {
		t.Fatalf("B data mismatch: %q %v", dec, err)
	}

	// B deletes, syncs; A syncs and the tombstone applies.
	if err := stB.DeleteAttachmentLocal(att.UUID); err != nil {
		t.Fatal(err)
	}
	if _, err := clientB.Sync(); err != nil {
		t.Fatal(err)
	}
	if !fake.atts[att.UUID].Deleted {
		t.Fatal("server should hold tombstone")
	}
	if _, err := clientA.Sync(); err != nil {
		t.Fatal(err)
	}
	rowsA, _ := stA.ListAttachmentsOfMemo("memo-1")
	if len(rowsA) != 0 {
		t.Fatalf("A should have no live attachments: %+v", rowsA)
	}
}
