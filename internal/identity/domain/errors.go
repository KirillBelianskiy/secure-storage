package domain

import "errors"

var (
	ErrInvalidLogin        = errors.New("login must contain 8–64 characters without whitespace or control characters")
	ErrInvalidPasswordHash = errors.New("password hash must not be empty")
	ErrInvalidSession      = errors.New("invalid session")
	ErrUserNotFound        = errors.New("user not found")
	ErrLoginTaken          = errors.New("login already taken")
	ErrSessionNotFound     = errors.New("session not found")
)
