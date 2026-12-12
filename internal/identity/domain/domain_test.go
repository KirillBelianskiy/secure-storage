package domain

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestUserValidation(t *testing.T) {
	for _, login := range []string{"short", "has space", "bad\tlogin", strings.Repeat("x", 65), "broken\xfflogin"} {
		if _, err := NewUser(login, "hash"); !errors.Is(err, ErrInvalidLogin) {
			t.Errorf("%q: %v", login, err)
		}
	}
	if _, err := NewUser("validuser", ""); !errors.Is(err, ErrInvalidPasswordHash) {
		t.Fatal(err)
	}
	user, err := NewUser("кирилл18", "hash")
	if err != nil || user.Login != "кирилл18" || user.PasswordHash != "hash" || user.CreatedAt.IsZero() {
		t.Fatalf("user = %+v, %v", user, err)
	}
}

func TestSessionValidationAndExpiryBoundary(t *testing.T) {
	for _, tc := range []struct {
		id   int64
		hash string
		ttl  time.Duration
	}{{0, "hash", time.Second}, {1, "", time.Second}, {1, "hash", 0}, {1, "hash", -time.Second}} {
		if _, err := NewSession(tc.id, tc.hash, tc.ttl); !errors.Is(err, ErrInvalidSession) {
			t.Fatal(err)
		}
	}
	session, err := NewSession(1, "hash", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if session.ExpiresAt.Sub(session.CreatedAt) != time.Second ||
		session.IsExpired(session.ExpiresAt.Add(-time.Nanosecond)) || !session.IsExpired(session.ExpiresAt) {
		t.Fatalf("incorrect expiration: %+v", session)
	}
}
