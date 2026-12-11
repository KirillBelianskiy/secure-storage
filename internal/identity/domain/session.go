package domain

import (
	"errors"
	"time"
)

type Session struct {
	TokenHash string
	UserID    int64
	CreatedAt time.Time
	ExpiresAt time.Time
}

func NewSession(userID int64, tokenHash string, ttl time.Duration) (*Session, error) {
	if tokenHash == "" {
		return nil, errors.New("token hash must not be empty")
	}
	if userID <= 0 {
		return nil, errors.New("invalid user ID")
	}
	if ttl <= 0 {
		return nil, errors.New("session TTL must be positive")
	}

	now := time.Now().UTC()

	newSession := Session{
		TokenHash: tokenHash,
		UserID:    userID,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}

	return &newSession, nil
}

func (s Session) isExpired() bool {
	return !time.Now().UTC().Before(s.ExpiresAt)
}
