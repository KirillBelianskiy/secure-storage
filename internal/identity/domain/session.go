package domain

import "time"

type Session struct {
	TokenHash string
	UserID    int64
	CreatedAt time.Time
	ExpiresAt time.Time
}

func NewSession(userID int64, tokenHash string, ttl time.Duration) (*Session, error) {
	if tokenHash == "" || userID <= 0 || ttl <= 0 {
		return nil, ErrInvalidSession
	}
	now := time.Now().UTC()
	return &Session{TokenHash: tokenHash, UserID: userID, CreatedAt: now, ExpiresAt: now.Add(ttl)}, nil
}

func (s Session) IsExpired(at time.Time) bool {
	return !at.Before(s.ExpiresAt)
}
