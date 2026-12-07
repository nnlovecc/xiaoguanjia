//go:build !windows

package secret

import "encoding/base64"

// Dev-only fallback for non-Windows builds (used for local testing on Linux).
// The shipped Windows build uses DPAPI. This fallback is NOT secure storage.
func Protect(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	return []byte(base64.StdEncoding.EncodeToString(plain)), nil
}

func Unprotect(enc []byte) ([]byte, error) {
	if len(enc) == 0 {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(string(enc))
}
