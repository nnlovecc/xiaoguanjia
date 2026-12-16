package syncclient

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"xiaoguanjia/internal/model"
	"xiaoguanjia/internal/store"
)

// fakeSyncServer emulates /api/sync cursor semantics: it reports a
// monotonic sequence; after wipe() the sequence restarts at 0 and all
// previously stored rows are gone. Pull echoes rows with seq > cursor,
// including rows pushed in the same request (like the real server).
type fakeSyncServer struct {
	seq   atomic.Int64
	memos atomic.Int64 // number of memos the "server" currently holds
	rows  []model.MemoSync
	seqs  []int64
}

func (f *fakeSyncServer) handler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/attachments" {
		_, _ = w.Write([]byte("[]"))
		return
	}
	var push model.SyncPush
	if err := json.NewDecoder(r.Body).Decode(&push); err != nil {
		http.Error(w, "bad", 400)
		return
	}
	for _, m := range push.Memos {
		f.seq.Add(1)
		f.rows = append(f.rows, m)
		f.seqs = append(f.seqs, f.seq.Load())
	}
	f.memos.Store(int64(len(f.rows)))
	pull := model.SyncPull{
		Memos: []model.MemoSync{}, Creds: []model.CredSync{},
		Subs: []model.SubSync{}, ReminderLog: []model.ReminderLogSync{},
		Cursor: f.seq.Load(),
	}
	for i, m := range f.rows {
		if f.seqs[i] > push.Cursor {
			pull.Memos = append(pull.Memos, m)
		}
	}
	_ = json.NewEncoder(w).Encode(pull)
}

func (f *fakeSyncServer) wipe() {
	f.seq.Store(0)
	f.memos.Store(0)
	f.rows = nil
	f.seqs = nil
}

func TestServerResetRecovery(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	st.SetDeviceID("dev-a")
	fake := &fakeSyncServer{}
	fake.seq.Store(30) // server already has history up to seq 30
	ts := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer ts.Close()

	c := &Client{Store: st, BaseURL: ts.URL, Token: "tok", DeviceID: "dev-a"}
	if _, err := st.AddMemo("购物清单", "牛奶、鸡蛋"); err != nil {
		t.Fatal(err)
	}
	res, err := c.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if res.ServerReset {
		t.Fatal("unexpected ServerReset on healthy sync")
	}
	if fake.memos.Load() != 1 {
		t.Fatalf("server memos after first sync: %d", fake.memos.Load())
	}
	// Memo is clean now; a second sync pushes nothing.
	res, err = c.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if res.ServerReset {
		t.Fatal("unexpected ServerReset on second sync")
	}

	// Server database wiped: sequence restarts, rows gone.
	fake.wipe()
	res, err = c.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if !res.ServerReset {
		t.Fatal("expected ServerReset after wipe")
	}
	if fake.memos.Load() != 1 {
		t.Fatalf("server memos after recovery: %d, want 1 (re-uploaded)", fake.memos.Load())
	}
	// Local data intact and clean again.
	memos, err := st.ListMemos()
	if err != nil || len(memos) != 1 || memos[0].Title != "购物清单" {
		t.Fatalf("local memos: %+v err=%v", memos, err)
	}
	dirty, err := st.DirtyMemos()
	if err != nil || len(dirty) != 0 {
		t.Fatalf("dirty after recovery: %d err=%v", len(dirty), err)
	}
}
