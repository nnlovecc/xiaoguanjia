// Package favicon resolves a website's icon the way a browser would:
// direct /favicon.ico, icons declared in the page HTML, well-known
// paths, the parent domain, then DuckDuckGo's icon cache. Requests
// carry browser-like headers because some CDNs (e.g. Cloudflare)
// reject bare HTTP clients even for static assets.
package favicon

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// DDGBase is overridable in tests.
	DDGBase = "https://icons.duckduckgo.com/ip3/"
	client  = &http.Client{Timeout: 6 * time.Second}
	cache   sync.Map // host -> *entry
)

type entry struct {
	data []byte
	ct   string
	ok   bool
	at   time.Time
}

const cacheTTL = 24 * time.Hour

// Fetch returns the icon bytes and content type for host.
func Fetch(host string) ([]byte, string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || !strings.Contains(host, ".") {
		return nil, "", fmt.Errorf("bad host")
	}
	if v, hit := cache.Load(host); hit {
		e := v.(*entry)
		if time.Since(e.at) < cacheTTL {
			if e.ok {
				return e.data, e.ct, nil
			}
			return nil, "", fmt.Errorf("no icon for %s", host)
		}
	}
	data, ct, err := resolve(host)
	cache.Store(host, &entry{data: data, ct: ct, ok: err == nil, at: time.Now()})
	return data, ct, err
}

func resolve(host string) ([]byte, string, error) {
	hosts := []string{host}
	if labels := strings.Split(host, "."); len(labels) >= 3 {
		hosts = append(hosts, strings.Join(labels[1:], "."))
	}
	for _, h := range hosts {
		if data, ct, err := tryURL("https://" + h + "/favicon.ico"); err == nil {
			return data, ct, nil
		}
		if data, ct, err := fromPage(h); err == nil {
			return data, ct, nil
		}
		for _, p := range []string{"/apple-touch-icon.png", "/apple-icon.png", "/icon.svg"} {
			if data, ct, err := tryURL("https://" + h + p); err == nil {
				return data, ct, nil
			}
		}
	}
	for _, h := range hosts {
		if data, ct, err := tryURL(DDGBase + url.PathEscape(h) + ".ico"); err == nil {
			return data, ct, nil
		}
	}
	return nil, "", fmt.Errorf("no icon for %s", host)
}

var linkTagRe = regexp.MustCompile(`(?is)<link[^>]+>`)
var attrRe = regexp.MustCompile(`(?i)(rel|href|sizes)\s*=\s*["']([^"']*)["']`)

func fromPage(host string) ([]byte, string, error) {
	body, err := get("https://" + host + "/")
	if err != nil {
		return nil, "", err
	}
	if len(body) > 512*1024 {
		body = body[:512*1024]
	}
	type cand struct {
		href string
		rank int
	}
	var cands []cand
	for _, tag := range linkTagRe.FindAllString(string(body), -1) {
		attrs := map[string]string{}
		for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
			attrs[strings.ToLower(m[1])] = m[2]
		}
		rel := strings.ToLower(attrs["rel"])
		if !strings.Contains(rel, "icon") || attrs["href"] == "" {
			continue
		}
		rank := 1
		if strings.Contains(rel, "apple-touch-icon") {
			rank = 3
		} else if strings.Contains(rel, "shortcut") {
			rank = 2
		}
		if s := attrs["sizes"]; s != "" {
			if n, err := strconv.Atoi(strings.SplitN(s, "x", 2)[0]); err == nil && n >= 96 {
				rank += 2
			}
		}
		cands = append(cands, cand{attrs["href"], rank})
	}
	// Highest rank first.
	for i := 0; i < len(cands); i++ {
		for j := i + 1; j < len(cands); j++ {
			if cands[j].rank > cands[i].rank {
				cands[i], cands[j] = cands[j], cands[i]
			}
		}
	}
	base := &url.URL{Scheme: "https", Host: host, Path: "/"}
	for _, c := range cands {
		ref, err := url.Parse(c.href)
		if err != nil {
			continue
		}
		if data, ct, err := tryURL(base.ResolveReference(ref).String()); err == nil {
			return data, ct, nil
		}
	}
	return nil, "", fmt.Errorf("no declared icon")
}

func tryURL(u string) ([]byte, string, error) {
	data, err := get(u)
	if err != nil {
		return nil, "", err
	}
	ct, ok := sniff(data)
	if !ok {
		return nil, "", fmt.Errorf("not an image")
	}
	return data, ct, nil
}

func get(u string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "image/avif,image/webp,image/png,image/svg+xml,image/*,*/*;q=0.8,text/html;q=0.5")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512*1024))
}

func sniff(data []byte) (string, bool) {
	switch {
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0, 0, 1, 0}):
		return "image/x-icon", true
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}):
		return "image/png", true
	case len(data) >= 3 && bytes.Equal(data[:3], []byte{0xFF, 0xD8, 0xFF}):
		return "image/jpeg", true
	case len(data) >= 6 && (bytes.Equal(data[:6], []byte("GIF87a")) || bytes.Equal(data[:6], []byte("GIF89a"))):
		return "image/gif", true
	case len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return "image/webp", true
	}
	head := data
	if len(head) > 1024 {
		head = head[:1024]
	}
	if bytes.Contains(head, []byte("<svg")) {
		return "image/svg+xml", true
	}
	return "", false
}
