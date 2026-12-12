package application

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/KirillBelianskiy/secure-storage/internal/identity/domain"
)

var (
	ErrInvalidPassword    = errors.New("password must contain 8–1024 bytes of valid UTF-8")
	ErrInvalidCredentials = errors.New("invalid login or password")
	ErrUnauthenticated    = errors.New("authentication required")
)

type Credentials interface {
	HashPassword(password string) (string, error)
	VerifyPassword(password, hash string) (bool, error)
	GenerateToken() (string, error)
	HashToken(token string) string
}

type PublicUser struct {
	ID        int64
	Login     string
	CreatedAt time.Time
}

type LoginResult struct {
	Token     string
	ExpiresAt time.Time
}

type AuthService struct {
	users       domain.UserRepository
	sessions    domain.SessionRepository
	credentials Credentials
	ttl         time.Duration
	dummyHash   string
}

func NewAuthService(users domain.UserRepository, sessions domain.SessionRepository, credentials Credentials, ttl time.Duration) (*AuthService, error) {
	if ttl <= 0 {
		return nil, domain.ErrInvalidSession
	}
	dummyHash, err := credentials.HashPassword("unused login password")
	if err != nil {
		return nil, fmt.Errorf("prepare dummy password hash: %w", err)
	}
	return &AuthService{users: users, sessions: sessions, credentials: credentials, ttl: ttl, dummyHash: dummyHash}, nil
}

func (s *AuthService) Register(ctx context.Context, login, password string) (PublicUser, error) {
	if err := domain.ValidateLogin(login); err != nil {
		return PublicUser{}, err
	}
	if len(password) < 8 || len(password) > 1024 || !utf8.ValidString(password) {
		return PublicUser{}, ErrInvalidPassword
	}
	if err := ctx.Err(); err != nil {
		return PublicUser{}, err
	}
	hash, err := s.credentials.HashPassword(password)
	if err != nil {
		return PublicUser{}, fmt.Errorf("hash password: %w", err)
	}
	user, err := domain.NewUser(login, hash)
	if err != nil {
		return PublicUser{}, err
	}
	if err := s.users.Create(ctx, user); err != nil {
		return PublicUser{}, err
	}
	return PublicUser{ID: user.ID, Login: user.Login, CreatedAt: user.CreatedAt}, nil
}

func (s *AuthService) Login(ctx context.Context, login, password string) (LoginResult, error) {
	if login == "" || password == "" || len(password) > 1024 {
		return LoginResult{}, ErrInvalidCredentials
	}
	user, err := s.users.GetByLogin(ctx, login)
	if errors.Is(err, domain.ErrUserNotFound) {
		// Perform comparable Argon2id work for an unknown account.
		_, _ = s.credentials.VerifyPassword(password, s.dummyHash)
		return LoginResult{}, ErrInvalidCredentials
	}
	if err != nil {
		return LoginResult{}, err
	}
	valid, err := s.credentials.VerifyPassword(password, user.PasswordHash)
	if err != nil {
		return LoginResult{}, fmt.Errorf("verify stored password: %w", err)
	}
	if !valid {
		return LoginResult{}, ErrInvalidCredentials
	}
	token, err := s.credentials.GenerateToken()
	if err != nil {
		return LoginResult{}, fmt.Errorf("generate session token: %w", err)
	}
	session, err := domain.NewSession(user.ID, s.credentials.HashToken(token), s.ttl)
	if err != nil {
		return LoginResult{}, err
	}
	if err := s.sessions.Create(ctx, session); err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Token: token, ExpiresAt: session.ExpiresAt}, nil
}

func (s *AuthService) Authenticate(ctx context.Context, token string) (int64, error) {
	if token == "" {
		return 0, ErrUnauthenticated
	}
	session, err := s.sessions.GetByTokenHash(ctx, s.credentials.HashToken(token))
	switch {
	case errors.Is(err, domain.ErrSessionNotFound):
		return 0, ErrUnauthenticated
	case err != nil:
		return 0, err
	case session.IsExpired(time.Now()):
		return 0, ErrUnauthenticated
	default:
		return session.UserID, nil
	}
}

func (s *AuthService) Logout(ctx context.Context, token string) error {
	err := s.sessions.Delete(ctx, s.credentials.HashToken(token))
	if errors.Is(err, domain.ErrSessionNotFound) {
		return ErrUnauthenticated
	}
	return err
}
