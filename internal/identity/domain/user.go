package domain

import (
	"errors"
	"time"
)

type User struct {
	ID           int64
	Login        string
	PasswordHash string
	CreatedAt    time.Time
}

func NewUser(login, passwordHash string) (*User, error) {
	if len(login) < 8 {
		return nil, errors.New("login must be at least 8 characters long")
	}
	if len(passwordHash) == 0 {
		return nil, errors.New("password hash must not be empty")
	}
	newUser := User{
		Login:        login,
		PasswordHash: passwordHash,
		CreatedAt:    time.Now().UTC(),
	}

	return &newUser, nil
}
