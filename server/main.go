package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	_ "time/tzdata"

	"xiaoguanjia/frontend"
)

type Config struct {
	Listen       string `json:"listen"`
	MySQLDSN     string `json:"mysql_dsn"`
	ServerSecret string `json:"server_secret"`
	Timezone     string `json:"timezone"`
	CookieSecure bool   `json:"cookie_secure"`
}

type Server struct {
	cfg     Config
	store   *ServerStore
	loc     *time.Location
	limiter *loginLimiter
}

func loadConfig() (Config, error) {
	cfg := Config{Listen: "127.0.0.1:8787", Timezone: "Asia/Urumqi"}
	path := os.Getenv("XGJ_CONFIG")
	if path == "" {
		path = "config.json"
	}
	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("config.json 解析失败：%w", err)
		}
	} else if !os.IsNotExist(err) {
		return cfg, err
	}
	if v := os.Getenv("XGJ_LISTEN"); v != "" {
		cfg.Listen = v
	}
	if v := os.Getenv("XGJ_MYSQL_DSN"); v != "" {
		cfg.MySQLDSN = v
	}
	if v := os.Getenv("XGJ_SERVER_SECRET"); v != "" {
		cfg.ServerSecret = v
	}
	if v := os.Getenv("XGJ_TIMEZONE"); v != "" {
		cfg.Timezone = v
	}
	if cfg.MySQLDSN == "" {
		return cfg, fmt.Errorf("未配置 MySQL 连接（config.json 的 mysql_dsn 或环境变量 XGJ_MYSQL_DSN）")
	}
	if cfg.ServerSecret == "" {
		cfg.ServerSecret = randomToken()
		out, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(path, out, 0600); err != nil {
			return cfg, fmt.Errorf("生成 server_secret 后写入 %s 失败：%w", path, err)
		}
		log.Printf("已自动生成 server_secret 并写入 %s（请勿修改，否则已加密保存的设置将无法读取）", path)
	}
	return cfg, nil
}

func main() {
	log.SetFlags(log.LstdFlags)
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("配置错误：%v", err)
	}
	initServerKey(cfg.ServerSecret)

	loc, err := time.LoadLocation(cfg.Timezone)
	if err != nil {
		log.Fatalf("时区 %q 无效：%v", cfg.Timezone, err)
	}

	store, err := OpenMySQL(cfg.MySQLDSN)
	if err != nil {
		log.Fatalf("连接 MySQL 失败：%v", err)
	}
	log.Println("MySQL 连接成功")

	srv := &Server{cfg: cfg, store: store, loc: loc, limiter: newLoginLimiter()}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", srv.handleState)
	mux.HandleFunc("POST /api/setup", srv.handleSetup)
	mux.HandleFunc("POST /api/login", srv.handleLogin)
	mux.HandleFunc("POST /api/logout", srv.handleLogout)
	mux.HandleFunc("POST /api/password", srv.handleChangePassword)
	mux.HandleFunc("GET /api/sync-token", srv.handleGetSyncToken)
	mux.HandleFunc("POST /api/sync-token/regenerate", srv.handleRegenerateSyncToken)
	mux.HandleFunc("GET /api/memos", srv.handleListMemos)
	mux.HandleFunc("POST /api/memos", srv.handleSaveMemo)
	mux.HandleFunc("DELETE /api/memos/", srv.handleDeleteMemo)
	mux.HandleFunc("POST /api/memos/", srv.handleUploadAttachment)
	mux.HandleFunc("GET /api/memos/", srv.handleListAttachments)
	mux.HandleFunc("GET /api/attachments", srv.handleListAllAttachmentsSync)
	mux.HandleFunc("GET /api/attachments/", srv.handleDownloadAttachment)
	mux.HandleFunc("DELETE /api/attachments/", srv.handleDeleteAttachment)
	mux.HandleFunc("GET /api/creds", srv.handleListCreds)
	mux.HandleFunc("POST /api/creds", srv.handleSaveCred)
	mux.HandleFunc("DELETE /api/creds/", srv.handleDeleteCred)
	mux.HandleFunc("GET /api/vault/meta", srv.handleGetVaultMeta)
	mux.HandleFunc("POST /api/vault/meta", srv.handleSaveVaultMeta)
	mux.HandleFunc("GET /api/subs", srv.handleListSubs)
	mux.HandleFunc("POST /api/subs", srv.handleSaveSub)
	mux.HandleFunc("DELETE /api/subs/", srv.handleDeleteSub)
	mux.HandleFunc("POST /api/subs/renew", srv.handleRenewSub)
	mux.HandleFunc("GET /api/settings", srv.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", srv.handleSaveSettings)
	mux.HandleFunc("POST /api/test/email", srv.handleTestEmail)
	mux.HandleFunc("POST /api/test/wechat", srv.handleTestWeChat)
	mux.HandleFunc("POST /api/test/iyuu", srv.handleTestIYUU)
	mux.HandleFunc("POST /api/remind/check", srv.handleRemindCheck)
	mux.HandleFunc("GET /api/favicon", srv.handleFavicon)
	mux.HandleFunc("POST /api/sync", srv.handleSync)

	staticFS, _ := fs.Sub(frontend.FS, ".")
	fileServer := http.FileServer(http.FS(staticFS))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			data, _ := frontend.FS.ReadFile("index.html")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(data)
			return
		}
		fileServer.ServeHTTP(w, r)
	})

	go srv.reminderLoop()

	abs, _ := filepath.Abs(".")
	log.Printf("小管家网页版已启动：http://%s（工作目录 %s）", cfg.Listen, abs)
	log.Fatal(http.ListenAndServe(cfg.Listen, mux))
}

func (srv *Server) reminderLoop() {
	time.Sleep(5 * time.Second)
	srv.tickReminders()
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		srv.tickReminders()
	}
}

func (srv *Server) tickReminders() {
	msg := srv.runReminderCheck()
	log.Printf("提醒检查：%s", msg)
}
