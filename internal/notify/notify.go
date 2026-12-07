package notify

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

type SMTPConfig struct {
	Host        string
	Port        int
	Username    string
	Password    string
	From        string
	To          string
	ImplicitTLS bool // true for port 465 style
	STARTTLS    bool // true for port 587 style
}

type Preset struct {
	Host        string
	Port        int
	ImplicitTLS bool
	STARTTLS    bool
	Note        string
}

var SMTPPresets = map[string]Preset{
	"QQ邮箱":    {Host: "smtp.qq.com", Port: 465, ImplicitTLS: true, Note: "密码填邮箱的授权码，不是登录密码"},
	"163邮箱":   {Host: "smtp.163.com", Port: 465, ImplicitTLS: true, Note: "密码填邮箱的授权码，不是登录密码"},
	"Gmail":   {Host: "smtp.gmail.com", Port: 587, STARTTLS: true, Note: "密码填应用专用密码"},
	"Outlook": {Host: "smtp.office365.com", Port: 587, STARTTLS: true, Note: "密码填登录密码或应用密码"},
}

func SendEmail(cfg SMTPConfig, subject, body string) error {
	if cfg.Host == "" || cfg.Username == "" || cfg.Password == "" {
		return fmt.Errorf("邮箱设置不完整")
	}
	from := cfg.From
	if from == "" {
		from = cfg.Username
	}
	to := cfg.To
	if to == "" {
		to = cfg.Username
	}
	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
	msg := buildMessage(from, to, subject, body)

	var client *smtp.Client
	var err error
	if cfg.ImplicitTLS {
		conn, derr := tls.Dial("tcp", addr, &tls.Config{ServerName: cfg.Host})
		if derr != nil {
			return fmt.Errorf("连接邮箱服务器失败: %w", derr)
		}
		client, err = smtp.NewClient(conn, cfg.Host)
		if err != nil {
			return err
		}
	} else {
		client, err = smtp.Dial(addr)
		if err != nil {
			return fmt.Errorf("连接邮箱服务器失败: %w", err)
		}
		if cfg.STARTTLS {
			if err := client.StartTLS(&tls.Config{ServerName: cfg.Host}); err != nil {
				return fmt.Errorf("启用 TLS 失败: %w", err)
			}
		}
	}
	defer client.Close()

	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("邮箱登录失败（检查账号和授权码）: %w", err)
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}

func buildMessage(from, to, subject, body string) []byte {
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("UTF-8", subject) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	b.WriteString("\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return []byte(b.String())
}

// SendServerChan pushes a message to WeChat via Server酱.
// SendKey starting with "sctp" uses the SC3 endpoint; others use Turbo.
func SendServerChan(sendKey, title, desp string) error {
	sendKey = strings.TrimSpace(sendKey)
	if sendKey == "" {
		return fmt.Errorf("未填写 Server酱 SendKey")
	}
	var endpoint string
	if strings.HasPrefix(sendKey, "sctp") {
		num := serverChanNum(sendKey)
		if num == "" {
			return fmt.Errorf("SendKey 格式不正确")
		}
		endpoint = fmt.Sprintf("https://%s.push.ft07.com/send/%s.send", num, sendKey)
	} else {
		endpoint = fmt.Sprintf("https://sctapi.ftqq.com/%s.send", sendKey)
	}
	form := url.Values{}
	form.Set("title", title)
	form.Set("desp", desp)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.PostForm(endpoint, form)
	if err != nil {
		return fmt.Errorf("发送微信提醒失败: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var res struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("微信提醒返回异常: %s", string(raw))
	}
	if res.Code != 0 {
		return fmt.Errorf("微信提醒发送失败，返回: %s", string(raw))
	}
	return nil
}

// SendIYUU pushes a message to WeChat via IYUU （爱语飞飞）.
// API: POST https://iyuu.cn/{token}.send with form fields text and desp.
func SendIYUU(token, title, desp string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return fmt.Errorf("未填写 IYUU 令牌")
	}
	endpoint := fmt.Sprintf("https://iyuu.cn/%s.send", token)
	form := url.Values{}
	form.Set("text", title)
	form.Set("desp", desp)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.PostForm(endpoint, form)
	if err != nil {
		return fmt.Errorf("发送 IYUU 提醒失败: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		return fmt.Errorf("IYUU 提醒返回异常（HTTP %d）: %s", resp.StatusCode, string(raw))
	}
	if res.ErrCode != 0 {
		msg := res.ErrMsg
		if msg == "" {
			msg = string(raw)
		}
		return fmt.Errorf("IYUU 提醒发送失败: %s", msg)
	}
	return nil
}

func serverChanNum(key string) string {
	// key form: sctp<num>t<token>
	rest := strings.TrimPrefix(key, "sctp")
	i := strings.IndexByte(rest, 't')
	if i <= 0 {
		return ""
	}
	num := rest[:i]
	for _, c := range num {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return num
}
