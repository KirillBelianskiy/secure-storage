package domain

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type User struct {
	ID           int64
	Login        string
	PasswordHash string
	CreatedAt    time.Time
}

func ValidateLogin(login string) error {
	count := utf8.RuneCountInString(login)
	if count < 8 || count > 64 || !utf8.ValidString(login) ||
		strings.ContainsFunc(login, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return ErrInvalidLogin
	}
	return nil
}

func NewUser(login, passwordHash string) (*User, error) {
	if err := ValidateLogin(login); err != nil {
		return nil, err
	}
	if passwordHash == "" {
		return nil, ErrInvalidPasswordHash
	}
	return &User{Login: login, PasswordHash: passwordHash, CreatedAt: time.Now().UTC()}, nil
}
