package main

import (
	"fmt"
	"strconv"
	"strings"

	"xiaoguanjia/internal/model"
	"xiaoguanjia/internal/notify"
)

// serverSender sends reminders from the server using the synced settings.
// Unlike the desktop standalone mode, it never fakes delivery: with no
// channel configured it returns an error so the reminder stays pending.
type serverSender struct{ srv *Server }

func (s serverSender) Send(title, body string) ([]string, error) {
	settings, err := s.srv.store.GetSettings()
	if err != nil {
		return nil, err
	}
	v := map[string]string{}
	if settings != nil {
		v = settings.Values
	}
	var sent []string
	var errs []string

	port, _ := strconv.Atoi(v["smtp_port"])
	cfg := notify.SMTPConfig{
		Host: v["smtp_host"], Port: port,
		Username: v["smtp_user"], Password: v["smtp_password"],
		From: v["smtp_from"], To: v["smtp_to"],
		ImplicitTLS: v["smtp_tls"] == "implicit",
		STARTTLS:    v["smtp_tls"] == "starttls",
	}
	if cfg.Host != "" && cfg.Username != "" && cfg.Password != "" {
		if err := notify.SendEmail(cfg, title, body); err != nil {
			errs = append(errs, "邮件："+err.Error())
		} else {
			sent = append(sent, "邮件")
		}
	}
	if key := strings.TrimSpace(v["serverchan_key"]); key != "" {
		if err := notify.SendServerChan(key, title, body); err != nil {
			errs = append(errs, "微信（Server酱）："+err.Error())
		} else {
			sent = append(sent, "微信（Server酱）")
		}
	}
	if tok := strings.TrimSpace(v["iyuu_token"]); tok != "" {
		if err := notify.SendIYUU(tok, title, body); err != nil {
			errs = append(errs, "微信（IYUU）："+err.Error())
		} else {
			sent = append(sent, "微信（IYUU）")
		}
	}
	if len(sent) == 0 {
		if len(errs) == 0 {
			return nil, fmt.Errorf("未配置任何提醒通道（邮件、Server酱、IYUU 都未填写）")
		}
		return nil, fmt.Errorf("%s", strings.Join(errs, "；"))
	}
	return sent, nil
}

// remindSenderMode returns "server" or "desktop" from settings.
func (srv *Server) remindSenderMode() string {
	settings, err := srv.store.GetSettings()
	if err == nil && settings != nil {
		if settings.Values["remind_sender"] == "desktop" {
			return "desktop"
		}
	}
	return "server"
}

func settingsDTOFromBlob(b *model.SettingsSync) map[string]interface{} {
	v := map[string]string{}
	if b != nil {
		v = b.Values
	}
	port, _ := strconv.Atoi(v["smtp_port"])
	if port == 0 {
		port = 465
	}
	return map[string]interface{}{
		"host": v["smtp_host"], "port": port,
		"username": v["smtp_user"], "password": v["smtp_password"],
		"from": v["smtp_from"], "to": v["smtp_to"],
		"tlsMode": tlsModeOr(v["smtp_tls"]), "sendKey": v["serverchan_key"],
		"iyuu": v["iyuu_token"], "autostart": v["autostart"] == "1",
		"tray": v["tray"] != "0", "remindSender": remindSenderOr(v["remind_sender"]),
	}
}

func tlsModeOr(s string) string {
	if s == "implicit" || s == "starttls" || s == "none" {
		return s
	}
	return "implicit"
}

func remindSenderOr(s string) string {
	if s == "desktop" {
		return "desktop"
	}
	return "server"
}
