package crypto

import "testing"

func TestEncryptDecryptRoundtrip(t *testing.T) {
	salt, err := NewSalt()
	if err != nil {
		t.Fatal(err)
	}
	key := DeriveKey("correct horse battery staple", salt)
	enc, err := Encrypt(key, []byte("my-secret-password"))
	if err != nil {
		t.Fatal(err)
	}
	dec, err := Decrypt(key, enc)
	if err != nil {
		t.Fatal(err)
	}
	if string(dec) != "my-secret-password" {
		t.Fatalf("roundtrip mismatch: %q", dec)
	}
}

func TestWrongKeyFails(t *testing.T) {
	salt, _ := NewSalt()
	key := DeriveKey("right-password", salt)
	enc, _ := Encrypt(key, []byte("secret"))
	wrong := DeriveKey("wrong-password", salt)
	if _, err := Decrypt(wrong, enc); err == nil {
		t.Fatal("decrypt with wrong key should fail")
	}
}

func TestVerifier(t *testing.T) {
	salt, _ := NewSalt()
	key := DeriveKey("pw123456", salt)
	v, err := MakeVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	if !CheckVerifier(key, v) {
		t.Fatal("verifier should pass with correct key")
	}
	if CheckVerifier(DeriveKey("other", salt), v) {
		t.Fatal("verifier should fail with wrong key")
	}
}
