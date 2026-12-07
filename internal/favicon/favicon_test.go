package favicon

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var pngBytes = []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3}
var icoBytes = []byte{0, 0, 1, 0, 1, 0, 16, 16}

func TestFetchDirectFavicon(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			_, _ = w.Write(icoBytes)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	client = srv.Client()
	host := strings.TrimPrefix(srv.URL, "https://")
	data, ct, err := Fetch(host)
	if err != nil {
		t.Fatal(err)
	}
	if ct != "image/x-icon" || len(data) != len(icoBytes) {
		t.Fatalf("got ct=%s len=%d", ct, len(data))
	}
}

func TestFetchDeclaredIcon(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><head><link rel="icon" href="/favicon.ico"><link rel="apple-touch-icon" sizes="180x180" href="/apple-icon.png"></head></html>`)
		case "/apple-icon.png":
			_, _ = w.Write(pngBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client = srv.Client()
	host := strings.TrimPrefix(srv.URL, "https://")
	data, ct, err := Fetch(host)
	if err != nil {
		t.Fatal(err)
	}
	if ct != "image/png" || len(data) != len(pngBytes) {
		t.Fatalf("got ct=%s len=%d", ct, len(data))
	}
}

func TestFetchDDGFallbackSkips404(t *testing.T) {
	ddg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "example.com") {
			_, _ = w.Write(icoBytes)
			return
		}
		w.WriteHeader(404)
		_, _ = w.Write(pngBytes) // placeholder body must be ignored on 404
	}))
	defer ddg.Close()
	old := DDGBase
	DDGBase = ddg.URL + "/ip3/"
	defer func() { DDGBase = old }()
	client = &http.Client{}

	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer site.Close()
	client = site.Client()
	host := strings.TrimPrefix(site.URL, "https://") // 127.0.0.1:port — no parent, DDG path contains host
	// DDG handler keys on example.com; emulate by direct resolve on a fake host:
	data, ct, err := tryURL(DDGBase + "example.com.ico")
	if err != nil || ct != "image/x-icon" {
		t.Fatalf("ddg ok case: ct=%s err=%v", ct, err)
	}
	_ = data
	if _, _, err := tryURL(DDGBase + "missing.example.ico"); err == nil {
		t.Fatal("404 placeholder must be rejected")
	}
	_ = host
}
