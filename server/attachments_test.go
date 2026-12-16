package main

import (
	"bytes"
	"testing"
)

func TestAttachmentCryptoRoundtrip(t *testing.T) {
	initServerKey("test-secret")
	plain := []byte("\x89PNG fake image bytes 12345")
	enc, err := encryptBytes(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, plain) {
		t.Fatal("ciphertext contains plaintext")
	}
	dec, err := decryptBytes(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatal("roundtrip mismatch")
	}
	// Blob helpers still compatible with old format.
	blob, err := encryptBlob("hello")
	if err != nil {
		t.Fatal(err)
	}
	if s, err := decryptBlob(blob); err != nil || s != "hello" {
		t.Fatalf("blob roundtrip: %q %v", s, err)
	}
}

func TestAttachmentTypes(t *testing.T) {
	for _, ext := range []string{".png", ".jpg", ".pdf", ".zip", ".docx"} {
		if _, ok := attachmentTypes[ext]; !ok {
			t.Fatalf("missing type %s", ext)
		}
	}
	for _, ext := range []string{".exe", ".sh", ".html", ".svg", ".php"} {
		if _, ok := attachmentTypes[ext]; ok {
			t.Fatalf("dangerous type allowed %s", ext)
		}
	}
	if got := urlEscapeFilename("中文 文件.png"); got != "%E4%B8%AD%E6%96%87%20%E6%96%87%E4%BB%B6.png" {
		t.Fatalf("escape: %s", got)
	}
}
