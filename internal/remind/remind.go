package remind

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"xiaoguanjia/internal/model"
)

// Sender delivers one reminder through all configured channels.
// It returns the channels that succeeded (e.g. ["邮件", "微信"]).
type Sender interface {
	Send(title, body string) (sent []string, err error)
}

// Store is the storage surface Check needs. Implemented by the desktop
// SQLite store and the server MySQL store. Reminder dedupe is keyed by
// subscription UUID so desktop and server share one "already sent" record.
// Thresholds are offsets in seconds before the expiry moment.
type Store interface {
	ListSubs() ([]model.Subscription, error)
	ReminderSent(subUUID, expiryDate string, threshold int) (bool, error)
	LogReminder(subUUID, expiryDate string, threshold int, channel string) error
}

const daySeconds = 86400

var offsetRe = regexp.MustCompile(`^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$`)

// ParseOffsetToken converts one stored token to seconds. A plain integer
// is legacy data and means days; otherwise d/h/m/s components are used
// (e.g. "2d3h30m", "45m", "0s").
func ParseOffsetToken(tok string) (int64, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(tok, 10, 64); err == nil {
		if n < 0 {
			return 0, false
		}
		return n * daySeconds, true
	}
	m := offsetRe.FindStringSubmatch(tok)
	if m == nil || (m[1] == "" && m[2] == "" && m[3] == "" && m[4] == "") {
		return 0, false
	}
	var total int64
	mult := []int64{daySeconds, 3600, 60, 1}
	for i := 1; i <= 4; i++ {
		if m[i] == "" {
			continue
		}
		n, err := strconv.ParseInt(m[i], 10, 64)
		if err != nil {
			return 0, false
		}
		total += n * mult[i-1]
	}
	return total, true
}

// ParseOffsets returns reminder offsets in seconds, largest first.
func ParseOffsets(s string) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, p := range strings.Split(s, ",") {
		if v, ok := ParseOffsetToken(p); ok && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		out = []int64{7 * daySeconds, 3 * daySeconds, daySeconds}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] > out[j] })
	return out
}

// ParseAbsolutes returns absolute reminder datetimes from tokens like
// "@2027-05-06T12:30:00", interpreted in loc.
func ParseAbsolutes(s string, loc *time.Location) []time.Time {
	var out []time.Time
	seen := map[int64]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if !strings.HasPrefix(p, "@") {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02T15:04:05", strings.TrimPrefix(p, "@"), loc)
		if err != nil {
			continue
		}
		if seen[t.Unix()] {
			continue
		}
		seen[t.Unix()] = true
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
}

// AbsoluteKey is the reminder-log dedupe key for an absolute reminder:
// the negated Unix time (distinct from offsets and the -1 expired key).
func AbsoluteKey(t time.Time) int64 { return -t.Unix() }
// days stay plain integers (readable by older versions), anything else
// uses d/h/m/s components.
func FormatOffsetToken(sec int64) string {
	if sec%daySeconds == 0 {
		return strconv.FormatInt(sec/daySeconds, 10)
	}
	d := sec / daySeconds
	h := sec % daySeconds / 3600
	m := sec % 3600 / 60
	s := sec % 60
	var b strings.Builder
	if d > 0 {
		fmt.Fprintf(&b, "%dd", d)
	}
	if h > 0 {
		fmt.Fprintf(&b, "%dh", h)
	}
	if m > 0 {
		fmt.Fprintf(&b, "%dm", m)
	}
	if s > 0 || b.Len() == 0 {
		fmt.Fprintf(&b, "%ds", s)
	}
	return b.String()
}

// FormatOffsetLabel renders an offset for display, e.g. 提前 7 天 /
// 提前 2天3时30分 / 到期当天.
func FormatOffsetLabel(sec int64) string {
	if sec == 0 {
		return "到期当天"
	}
	if sec%daySeconds == 0 {
		return fmt.Sprintf("提前 %d 天", sec/daySeconds)
	}
	d := sec / daySeconds
	h := sec % daySeconds / 3600
	m := sec % 3600 / 60
	s := sec % 60
	var parts []string
	if d > 0 {
		parts = append(parts, fmt.Sprintf("%d天", d))
	}
	if h > 0 {
		parts = append(parts, fmt.Sprintf("%d时", h))
	}
	if m > 0 {
		parts = append(parts, fmt.Sprintf("%d分", m))
	}
	if s > 0 {
		parts = append(parts, fmt.Sprintf("%d秒", s))
	}
	return "提前 " + strings.Join(parts, "")
}

// FormatRemaining renders a positive remaining duration for messages.
func FormatRemaining(sec int64) string {
	if sec <= 0 {
		return "今天到期"
	}
	d := sec / daySeconds
	h := sec % daySeconds / 3600
	m := sec % 3600 / 60
	s := sec % 60
	var parts []string
	if d > 0 {
		parts = append(parts, fmt.Sprintf("%d 天", d))
	}
	if h > 0 {
		parts = append(parts, fmt.Sprintf("%d 小时", h))
	}
	if m > 0 {
		parts = append(parts, fmt.Sprintf("%d 分钟", m))
	}
	if d == 0 && s > 0 {
		parts = append(parts, fmt.Sprintf("%d 秒", s))
	}
	if len(parts) == 0 {
		return "不到 1 分钟"
	}
	return "还剩 " + strings.Join(parts, " ")
}

func DaysLeft(expiry, now time.Time) int {
	loc := now.Location()
	e := time.Date(expiry.Year(), expiry.Month(), expiry.Day(), 0, 0, 0, 0, loc)
	n := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	return int(e.Sub(n).Hours() / 24)
}

// ExpiryMoment is the start (00:00 local) of the expiry date; offsets
// count back from this instant.
func ExpiryMoment(expiry, now time.Time) time.Time {
	return time.Date(expiry.Year(), expiry.Month(), expiry.Day(), 0, 0, 0, 0, now.Location())
}

// sentFor reports whether the reminder for offset (seconds) was already
// sent, including legacy log rows that stored whole-day thresholds.
func sentFor(st Store, subUUID, expiryStr string, offset int64) bool {
	done, _ := st.ReminderSent(subUUID, expiryStr, int(offset))
	if done {
		return true
	}
	if offset > 0 && offset%daySeconds == 0 {
		done, _ := st.ReminderSent(subUUID, expiryStr, int(offset/daySeconds))
		return done
	}
	return false
}

// Check inspects all subscriptions and sends due reminders.
// It returns human-readable lines for what was sent (for on-screen display).
func Check(st Store, sender Sender, now time.Time) []string {
	subs, err := st.ListSubs()
	if err != nil {
		return nil
	}
	var sentLines []string
	for _, sub := range subs {
		expiryStr := sub.ExpiryDate.Format("2006-01-02")
		moment := ExpiryMoment(sub.ExpiryDate, now)
		remaining := int64(moment.Sub(now) / time.Second)

		// Absolute reminders fire at their chosen datetime, independent
		// of the expiry-relative offsets below.
		var absDue []int64
		for _, at := range ParseAbsolutes(sub.RemindDays, now.Location()) {
			if !now.Before(at) {
				key := AbsoluteKey(at)
				if done, _ := st.ReminderSent(sub.UUID, expiryStr, int(key)); !done {
					absDue = append(absDue, key)
				}
			}
		}
		if len(absDue) > 0 {
			title := fmt.Sprintf("订阅提醒：%s", sub.Name)
			var body string
			if remaining > 0 {
				body = fmt.Sprintf("你的订阅「%s」将于 %s 到期，%s。%s", sub.Name, expiryStr, FormatRemaining(remaining), extraInfo(sub))
			} else if now.Before(moment.Add(24 * time.Hour)) {
				body = fmt.Sprintf("你的订阅「%s」今天（%s）到期。%s", sub.Name, expiryStr, extraInfo(sub))
			} else {
				body = fmt.Sprintf("你的订阅「%s」已于 %s 过期。%s", sub.Name, expiryStr, extraInfo(sub))
			}
			if fire(st, sender, sub, expiryStr, absDue, title, body) {
				sentLines = append(sentLines, title)
			}
		}

		if !now.Before(moment.Add(24 * time.Hour)) {
			done, _ := st.ReminderSent(sub.UUID, expiryStr, -1)
			if done {
				continue
			}
			days := DaysLeft(sub.ExpiryDate, now)
			title := fmt.Sprintf("订阅已过期：%s", sub.Name)
			body := fmt.Sprintf("你的订阅「%s」已于 %s 过期（%d 天前）。%s", sub.Name, expiryStr, -days, extraInfo(sub))
			if fire(st, sender, sub, expiryStr, []int64{-1}, title, body) {
				sentLines = append(sentLines, title)
			}
			continue
		}

		offsets := ParseOffsets(sub.RemindDays)
		var applicable []int64
		for _, o := range offsets {
			if remaining <= o {
				applicable = append(applicable, o)
			}
		}
		if len(applicable) == 0 {
			continue
		}
		target := int64(-1)
		for _, o := range applicable {
			if !sentFor(st, sub.UUID, expiryStr, o) && (target == -1 || o < target) {
				target = o
			}
		}
		if target == -1 {
			continue
		}
		var title, remainText string
		if remaining <= 0 {
			title = fmt.Sprintf("订阅今天到期：%s", sub.Name)
			remainText = "今天到期"
		} else {
			remainText = FormatRemaining(remaining)
			title = fmt.Sprintf("订阅快到期：%s（%s）", sub.Name, remainText)
		}
		body := fmt.Sprintf("你的订阅「%s」将于 %s 到期，%s。%s", sub.Name, expiryStr, remainText, extraInfo(sub))
		if fire(st, sender, sub, expiryStr, applicable, title, body) {
			sentLines = append(sentLines, title)
		}
	}
	return sentLines
}

func extraInfo(sub model.Subscription) string {
	var parts []string
	if sub.Price != "" {
		parts = append(parts, "价格："+sub.Price)
	}
	if sub.AutoRenew {
		parts = append(parts, "已设置自动续费")
	}
	if sub.Notes != "" {
		parts = append(parts, "备注："+sub.Notes)
	}
	if len(parts) == 0 {
		return ""
	}
	return "\n" + strings.Join(parts, "\n")
}

func fire(st Store, sender Sender, sub model.Subscription, expiryStr string, offsets []int64, title, body string) bool {
	channels, err := sender.Send(title, body)
	if len(channels) == 0 {
		return false
	}
	joined := strings.Join(channels, "+")
	for _, o := range offsets {
		_ = st.LogReminder(sub.UUID, expiryStr, int(o), joined)
	}
	_ = err
	return true
}
