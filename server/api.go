package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"xiaoguanjia/internal/favicon"
	"xiaoguanjia/internal/model"
	"xiaoguanjia/internal/notify"
	"xiaoguanjia/internal/remind"
)

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v interface{}) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}

func (srv *Server) requireSession(w http.ResponseWriter, r *http.Request) bool {
	if !srv.sessionAuthed(r) {
		writeErr(w, http.StatusUnauthorized, "未登录或登录已过期")
		return false
	}
	return true
}

// ---- state / auth ----

func (srv *Server) handleState(w http.ResponseWriter, r *http.Request) {
	_, initialized, _ := srv.store.GetKV("web_password_hash")
	writeJSON(w, 200, map[string]interface{}{
		"initialized": initialized,
		"authed":      srv.sessionAuthed(r),
	})
}

func (srv *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if _, initialized, _ := srv.store.GetKV("web_password_hash"); initialized {
		writeErr(w, 400, "已经设置过登录密码了")
		return
	}
	var req struct{ Password string }
	if err := readJSON(r, &req); err != nil || len(req.Password) < 6 {
		writeErr(w, 400, "登录密码至少 6 位")
		return
	}
	salt, hash, err := hashPassword(req.Password)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = srv.store.SetKV("web_password_salt", salt)
	_ = srv.store.SetKV("web_password_hash", hash)
	token, err := srv.regenerateSyncToken()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	srv.startSession(w, r)
	writeJSON(w, 200, map[string]interface{}{"ok": true, "syncToken": token})
}

func (srv *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if srv.limiter.locked(ip) {
		writeErr(w, 429, "登录失败次数过多，请 5 分钟后再试")
		return
	}
	var req struct{ Password string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	salt, _, _ := srv.store.GetKV("web_password_salt")
	hash, ok, _ := srv.store.GetKV("web_password_hash")
	if !ok || !checkPassword(req.Password, salt, hash) {
		srv.limiter.fail(ip)
		writeErr(w, 401, "密码不正确")
		return
	}
	srv.limiter.succeed(ip)
	srv.startSession(w, r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (srv *Server) startSession(w http.ResponseWriter, r *http.Request) {
	token := randomToken()
	_ = srv.store.CreateSession(tokenHash(token), time.Now().Add(30*24*time.Hour).Unix())
	srv.setSessionCookie(w, r, token)
}

func (srv *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		srv.store.DeleteSession(tokenHash(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (srv *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	var req struct{ OldPassword, NewPassword string }
	if err := readJSON(r, &req); err != nil || len(req.NewPassword) < 6 {
		writeErr(w, 400, "新密码至少 6 位")
		return
	}
	salt, _, _ := srv.store.GetKV("web_password_salt")
	hash, _, _ := srv.store.GetKV("web_password_hash")
	if !checkPassword(req.OldPassword, salt, hash) {
		writeErr(w, 401, "原密码不正确")
		return
	}
	ns, nh, err := hashPassword(req.NewPassword)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = srv.store.SetKV("web_password_salt", ns)
	_ = srv.store.SetKV("web_password_hash", nh)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (srv *Server) regenerateSyncToken() (string, error) {
	token := randomToken()
	if err := srv.store.SetKV("sync_token_hash", tokenHash(token)); err != nil {
		return "", err
	}
	enc, err := encryptBlob(token)
	if err != nil {
		return "", err
	}
	if err := srv.store.SetKV("sync_token_enc", enc); err != nil {
		return "", err
	}
	return token, nil
}

func (srv *Server) handleGetSyncToken(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	enc, ok, _ := srv.store.GetKV("sync_token_enc")
	if !ok {
		writeJSON(w, 200, map[string]string{"token": ""})
		return
	}
	token, err := decryptBlob(enc)
	if err != nil {
		writeErr(w, 500, "同步令牌读取失败")
		return
	}
	writeJSON(w, 200, map[string]string{"token": token})
}

func (srv *Server) handleRegenerateSyncToken(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	token, err := srv.regenerateSyncToken()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"token": token})
}

// ---- memos ----

func memoDTO(m model.MemoSync) map[string]interface{} {
	return map[string]interface{}{
		"id": m.UUID, "title": m.Title, "content": m.Content,
		"createdAt": formatDisplayTime(m.CreatedAt), "updatedAt": formatDisplayTime(m.UpdatedAt),
		"createdAtRaw": m.CreatedAt, "updatedAtRaw": m.UpdatedAt,
		"attachments": []map[string]interface{}{},
	}
}

func formatDisplayTime(s string) string {
	t := model.ParseTime(s)
	if t.IsZero() {
		return s
	}
	return t.Local().Format("2006-01-02 15:04")
}

func (srv *Server) handleListMemos(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	memos, err := srv.store.ListMemos()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := []map[string]interface{}{}
	atts, _ := srv.store.ListAllAttachmentMeta()
	for _, m := range memos {
		dto := memoDTO(m)
		list := []map[string]interface{}{}
		for _, a := range atts[m.UUID] {
			list = append(list, attachmentDTO(a))
		}
		dto["attachments"] = list
		out = append(out, dto)
	}
	writeJSON(w, 200, out)
}

func (srv *Server) handleSaveMemo(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	var req struct {
		ID, Title, Content, CreatedAt string
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	now := model.NowStr()
	m := model.MemoSync{
		UUID: req.ID, Title: req.Title, Content: req.Content,
		CreatedAt: req.CreatedAt, UpdatedAt: now, DeviceID: "web",
	}
	if m.UUID == "" {
		m.UUID = model.NewUUID()
		m.CreatedAt = now
	}
	if err := srv.store.UpsertMemo(m); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, memoDTO(m))
}

func (srv *Server) handleDeleteMemo(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	uuid := strings.TrimPrefix(r.URL.Path, "/api/memos/")
	m := model.MemoSync{UUID: uuid, UpdatedAt: model.NowStr(), Deleted: true, DeviceID: "web"}
	// Preserve existing fields on the tombstone.
	if memos, err := srv.store.ListMemos(); err == nil {
		for _, ex := range memos {
			if ex.UUID == uuid {
				m.Title, m.Content, m.CreatedAt = ex.Title, ex.Content, ex.CreatedAt
			}
		}
	}
	if err := srv.store.UpsertMemo(m); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = srv.store.DeleteAttachmentsOfMemo(uuid)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- creds / vault ----

func (srv *Server) handleListCreds(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	creds, err := srv.store.ListCreds()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := []map[string]interface{}{}
	for _, c := range creds {
		out = append(out, map[string]interface{}{
			"id": c.UUID, "siteName": c.SiteName, "url": c.URL,
			"username": c.Username, "notes": c.Notes, "category": model.NormalizeCategory(c.Category),
			"extra": c.Extra, "cvvEnc": c.CvvEnc,
			"hasPassword": c.PasswordEnc != "", "passwordEnc": c.PasswordEnc,
			"createdAt": c.CreatedAt, "updatedAt": c.UpdatedAt,
		})
	}
	writeJSON(w, 200, out)
}

func (srv *Server) handleSaveCred(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	var req struct {
		ID, SiteName, URL, Username, PasswordEnc, Notes, Category, Extra, CvvEnc, CreatedAt string
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	now := model.NowStr()
	c := model.CredSync{
		UUID: req.ID, SiteName: req.SiteName, URL: req.URL,
		Username: req.Username, PasswordEnc: req.PasswordEnc, Notes: req.Notes,
		Category: model.NormalizeCategory(req.Category), Extra: req.Extra, CvvEnc: req.CvvEnc,
		CreatedAt: req.CreatedAt, UpdatedAt: now, DeviceID: "web",
	}
	if c.UUID == "" {
		c.UUID = model.NewUUID()
		c.CreatedAt = now
	}
	if err := srv.store.UpsertCred(c); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]interface{}{"id": c.UUID})
}

func (srv *Server) handleDeleteCred(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	uuid := strings.TrimPrefix(r.URL.Path, "/api/creds/")
	c := model.CredSync{UUID: uuid, UpdatedAt: model.NowStr(), Deleted: true, DeviceID: "web"}
	if creds, err := srv.store.ListCreds(); err == nil {
		for _, ex := range creds {
			if ex.UUID == uuid {
				c.SiteName, c.URL, c.Username, c.PasswordEnc, c.Notes, c.Category, c.Extra, c.CvvEnc, c.CreatedAt =
					ex.SiteName, ex.URL, ex.Username, ex.PasswordEnc, ex.Notes, ex.Category, ex.Extra, ex.CvvEnc, ex.CreatedAt
			}
		}
	}
	if err := srv.store.UpsertCred(c); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (srv *Server) handleGetVaultMeta(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	meta, err := srv.store.GetMeta()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if meta == nil {
		writeJSON(w, 200, map[string]interface{}{"initialized": false})
		return
	}
	writeJSON(w, 200, map[string]interface{}{
		"initialized": true, "salt": meta.VaultSalt, "verifier": meta.VaultVerifier,
	})
}

func (srv *Server) handleSaveVaultMeta(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	var req struct {
		Salt, Verifier string
		Creds          []struct{ UUID, PasswordEnc, CvvEnc string }
		Subs           []struct{ UUID, PasswordEnc string }
	}
	if err := readJSON(r, &req); err != nil || req.Salt == "" || req.Verifier == "" {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	now := model.NowStr()
	meta := model.MetaSync{VaultSalt: req.Salt, VaultVerifier: req.Verifier, UpdatedAt: now, DeviceID: "web"}
	var creds []model.CredSync
	if len(req.Creds) > 0 {
		existing, _ := srv.store.ListCreds()
		byUUID := map[string]model.CredSync{}
		for _, e := range existing {
			byUUID[e.UUID] = e
		}
		for _, rc := range req.Creds {
			c := byUUID[rc.UUID]
			c.UUID = rc.UUID
			c.PasswordEnc = rc.PasswordEnc
			c.CvvEnc = rc.CvvEnc
			c.UpdatedAt = now
			c.DeviceID = "web"
			creds = append(creds, c)
		}
	}
	var subs []model.SubSync
	if len(req.Subs) > 0 {
		existing, _ := srv.store.ListSubSync()
		byUUID := map[string]model.SubSync{}
		for _, e := range existing {
			byUUID[e.UUID] = e
		}
		for _, rs := range req.Subs {
			s := byUUID[rs.UUID]
			s.UUID = rs.UUID
			s.PasswordEnc = rs.PasswordEnc
			s.UpdatedAt = now
			s.DeviceID = "web"
			subs = append(subs, s)
		}
	}
	if err := srv.store.SaveVaultMeta(meta, creds, subs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- subs ----

func subDTO(s model.SubSync, now time.Time) map[string]interface{} {
	exp, _ := time.Parse("2006-01-02", s.ExpiryDate)
	days := remind.DaysLeft(exp, now)
	status := "正常"
	if days < 0 {
		status = "已过期"
	} else if days == 0 {
		status = "今天到期"
	} else if days <= 7 {
		status = "即将到期"
	}
	return map[string]interface{}{
		"id": s.UUID, "name": s.Name, "expiry": s.ExpiryDate,
		"remindDays": s.RemindDays, "price": s.Price, "notes": s.Notes,
		"url": s.URL, "username": s.Username, "passwordEnc": s.PasswordEnc,
		"hasPassword":  s.PasswordEnc != "",
		"periodMonths": model.NormalizePeriodMonths(s.PeriodMonths),
		"autoRenew":    s.AutoRenew, "daysLeft": days, "status": status,
		"createdAt": s.CreatedAt,
	}
}

func (srv *Server) handleListSubs(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	subs, err := srv.store.ListSubSync()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	now := time.Now().In(srv.loc)
	out := []map[string]interface{}{}
	for _, s := range subs {
		out = append(out, subDTO(s, now))
	}
	writeJSON(w, 200, out)
}

func (srv *Server) handleSaveSub(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	var req struct {
		ID, Name, ExpiryDate, RemindDays, Price, Notes, URL, Username, PasswordEnc, CreatedAt string
		AutoRenew                                                                             bool
		PeriodMonths                                                                          int
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "订阅名称不能为空")
		return
	}
	if _, err := time.Parse("2006-01-02", req.ExpiryDate); err != nil {
		writeErr(w, 400, "到期日期格式不正确")
		return
	}
	now := model.NowStr()
	sub := model.SubSync{
		UUID: req.ID, Name: req.Name, ExpiryDate: req.ExpiryDate,
		RemindDays: req.RemindDays, Price: req.Price, Notes: req.Notes,
		URL: req.URL, Username: req.Username, PasswordEnc: req.PasswordEnc,
		PeriodMonths: model.NormalizePeriodMonths(req.PeriodMonths),
		AutoRenew:    req.AutoRenew, CreatedAt: req.CreatedAt,
		UpdatedAt: now, DeviceID: "web",
	}
	if sub.RemindDays == "" {
		sub.RemindDays = "7,3,1"
	}
	if sub.UUID == "" {
		sub.UUID = model.NewUUID()
		sub.CreatedAt = now
	}
	if err := srv.store.UpsertSub(sub); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, subDTO(sub, time.Now().In(srv.loc)))
}

func (srv *Server) handleRenewSub(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	var req struct{ ID string }
	if err := readJSON(r, &req); err != nil || req.ID == "" {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	subs, err := srv.store.ListSubSync()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, ex := range subs {
		if ex.UUID != req.ID {
			continue
		}
		exp, perr := time.Parse("2006-01-02", ex.ExpiryDate)
		if perr != nil {
			writeErr(w, 500, "到期日期不正确")
			return
		}
		ex.ExpiryDate = model.NextExpiry(exp, ex.PeriodMonths, time.Now().In(srv.loc)).Format("2006-01-02")
		ex.UpdatedAt = model.NowStr()
		ex.DeviceID = "web"
		if err := srv.store.UpsertSub(ex); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, subDTO(ex, time.Now().In(srv.loc)))
		return
	}
	writeErr(w, 404, "订阅不存在")
}

func (srv *Server) handleDeleteSub(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	uuid := strings.TrimPrefix(r.URL.Path, "/api/subs/")
	sub := model.SubSync{UUID: uuid, UpdatedAt: model.NowStr(), Deleted: true, DeviceID: "web"}
	if subs, err := srv.store.ListSubSync(); err == nil {
		for _, ex := range subs {
			if ex.UUID == uuid {
				sub = ex
				sub.Deleted = true
				sub.UpdatedAt = model.NowStr()
				sub.DeviceID = "web"
			}
		}
	}
	if err := srv.store.UpsertSub(sub); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleFavicon resolves and serves a site's icon server-side so the
// browser only ever talks to this server (and CDNs see browser-like
// requests from here rather than bare <img> loads).
func (srv *Server) handleFavicon(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	host := r.URL.Query().Get("host")
	data, ct, err := favicon.Fetch(host)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, max-age=86400")
	_, _ = w.Write(data)
}

// ---- settings / tests / remind ----

type settingsReq struct {
	Host         string
	Port         int
	Username     string
	Password     string
	From         string
	To           string
	TLSMode      string
	SendKey      string
	IYUU         string
	Autostart    bool
	Tray         bool
	RemindSender string
}

func (srv *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	blob, err := srv.store.GetSettings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, settingsDTOFromBlob(blob))
}

func (srv *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	var req settingsReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	values := map[string]string{
		"smtp_host": req.Host, "smtp_port": strconv.Itoa(req.Port),
		"smtp_user": req.Username, "smtp_password": req.Password,
		"smtp_from": req.From, "smtp_to": req.To,
		"smtp_tls": tlsModeOr(req.TLSMode), "serverchan_key": req.SendKey,
		"iyuu_token": req.IYUU, "autostart": boolStr(req.Autostart),
		"tray": boolStr(req.Tray), "remind_sender": remindSenderOr(req.RemindSender),
	}
	if err := srv.store.SaveSettings(values); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func (srv *Server) handleTestEmail(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	var req settingsReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	cfg := notify.SMTPConfig{
		Host: req.Host, Port: req.Port, Username: req.Username,
		Password: req.Password, From: req.From, To: req.To,
		ImplicitTLS: req.TLSMode == "implicit", STARTTLS: req.TLSMode == "starttls",
	}
	if err := notify.SendEmail(cfg, "小管家测试邮件", "这是一封来自小管家网页版的测试邮件，收到说明邮件提醒配置成功。"); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (srv *Server) handleTestWeChat(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	var req struct{ SendKey string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	if err := notify.SendServerChan(req.SendKey, "小管家测试提醒", "这是一条来自小管家网页版的测试微信提醒，收到说明 Server酱 配置成功。"); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (srv *Server) handleTestIYUU(w http.ResponseWriter, r *http.Request) {
	if !srv.requireSession(w, r) {
		return
	}
	var req struct{ Token string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	if err := notify.SendIYUU(req.Token, "小管家测试提醒", "这是一条来自小管家网页版的测试微信提醒，收到说明 IYUU 配置成功。"); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (srv *Server) handleRemindCheck(w http.ResponseWriter, r *http.Request) {
	if !srv.sessionAuthed(r) && !srv.tokenAuthed(r) {
		writeErr(w, 401, "未授权")
		return
	}
	msg := srv.runReminderCheck()
	writeJSON(w, 200, map[string]string{"message": msg})
}

func (srv *Server) runReminderCheck() string {
	if srv.remindSenderMode() == "desktop" {
		return "提醒发送方设置为本地版，服务器不发送提醒"
	}
	sent := remind.Check(srv.store, serverSender{srv}, time.Now().In(srv.loc))
	if len(sent) == 0 {
		return "检查完成：没有需要发送的提醒（或提醒通道未配置/发送失败，详见服务器日志）"
	}
	return fmt.Sprintf("已发送 %d 条提醒：%s", len(sent), strings.Join(sent, "；"))
}

// ---- sync ----

func (srv *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	if !srv.tokenAuthed(r) {
		writeErr(w, 401, "同步令牌不正确")
		return
	}
	var push model.SyncPush
	if err := readJSON(r, &push); err != nil {
		writeErr(w, 400, "同步数据格式不正确")
		return
	}
	pull, err := srv.store.ApplyPush(push)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, pull)
}
