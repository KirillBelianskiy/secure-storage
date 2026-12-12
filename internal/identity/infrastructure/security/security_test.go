package security

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestPasswords(t *testing.T) {
	first, err := HashPassword("password")
	if err != nil {
		t.Fatal(err)
	}
	second, err := HashPassword("password")
	if err != nil || second == first {
		t.Fatalf("password salts must differ: %v", err)
	}
	for password, want := range map[string]bool{"password": true, "wrong": false} {
		got, err := VerifyPassword(password, first)
		if got != want || err != nil {
			t.Errorf("verify = %t, %v", got, err)
		}
	}
	for _, hash := range []string{
		"broken", strings.Replace(first, "argon2id", "argon2i", 1),
		strings.Replace(first, "v=19", "v=99", 1), strings.Replace(first, "t=2", "t=9999", 1),
		strings.Join(append(strings.Split(first, "$")[:4], "bad", "bad"), "$"),
		first[:strings.LastIndex(first, "$")+1] + "bad",
	} {
		if valid, err := VerifyPassword("password", hash); valid || err == nil {
			t.Errorf("accepted malformed hash %q", hash)
		}
	}
}

func TestTokens(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		token, err := GenerateToken()
		raw, decodeErr := base64.RawURLEncoding.DecodeString(token)
		if err != nil || decodeErr != nil || len(raw) != 32 || seen[token] {
			t.Fatalf("invalid or duplicate token: %v, %v", err, decodeErr)
		}
		seen[token] = true
		if hash := HashToken(token); len(hash) != 64 || hash == token {
			t.Fatal("invalid token hash")
		}
	}
}
