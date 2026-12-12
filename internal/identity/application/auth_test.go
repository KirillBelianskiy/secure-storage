package application

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/KirillBelianskiy/secure-storage/internal/database"
	"github.com/KirillBelianskiy/secure-storage/internal/identity/domain"
	persistence "github.com/KirillBelianskiy/secure-storage/internal/identity/infrastructure/persistence/sqlite"
	"github.com/KirillBelianskiy/secure-storage/internal/identity/infrastructure/security"
)

func setupAuth(t *testing.T) (*AuthService, *sql.DB) {
	t.Helper()
	db, err := database.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "identity.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := database.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	service, err := NewAuthService(persistence.NewUserRepository(db), persistence.NewSessionRepository(db), security.Credentials{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return service, db
}

func TestAuthAndRepositories(t *testing.T) {
	service, db := setupAuth(t)
	ctx := t.Context()
	if _, err := service.Register(ctx, "bad", "password"); !errors.Is(err, domain.ErrInvalidLogin) {
		t.Fatal(err)
	}
	if _, err := service.Register(ctx, "customer1", ""); !errors.Is(err, ErrInvalidPassword) {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := service.Register(cancelled, "customer1", "password"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	user, err := service.Register(ctx, "customer1", "password")
	if err != nil || user.ID <= 0 || user.Login != "customer1" || user.CreatedAt.IsZero() {
		t.Fatalf("register: %+v, %v", user, err)
	}
	if _, err := service.Register(ctx, user.Login, "password"); !errors.Is(err, domain.ErrLoginTaken) {
		t.Fatal(err)
	}
	stored, err := service.users.GetByLogin(ctx, user.Login)
	if err != nil || stored.ID != user.ID || stored.Login != user.Login || stored.PasswordHash == "" || stored.PasswordHash == "password" || !stored.CreatedAt.Equal(user.CreatedAt) {
		t.Fatalf("lookup by login: %+v, %v", stored, err)
	}
	if _, err := service.users.GetByLogin(ctx, "missing-user"); !errors.Is(err, domain.ErrUserNotFound) {
		t.Fatal(err)
	}
	for _, attempt := range [][2]string{{user.Login, "wrong"}, {"unknown123", "password"}, {"", ""}} {
		if _, err := service.Login(ctx, attempt[0], attempt[1]); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	login, err := service.Login(ctx, user.Login, "password")
	if err != nil || login.Token == "" || !login.ExpiresAt.After(time.Now()) {
		t.Fatalf("login: %v", err)
	}
	hash := service.credentials.HashToken(login.Token)
	session, err := service.sessions.GetByTokenHash(ctx, hash)
	if err != nil || session.TokenHash != hash || !session.ExpiresAt.Equal(login.ExpiresAt) {
		t.Fatalf("session: %+v, %v", session, err)
	}
	if _, err := service.sessions.GetByTokenHash(ctx, login.Token); !errors.Is(err, domain.ErrSessionNotFound) {
		t.Fatal("raw token present in DB")
	}
	if id, err := service.Authenticate(ctx, login.Token); err != nil || id != user.ID {
		t.Fatalf("authenticate: %d, %v", id, err)
	}
	for _, token := range []string{"", "wrong"} {
		if _, err := service.Authenticate(ctx, token); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, "UPDATE sessions SET created_at = 1, expires_at = 2 WHERE token_hash = ?", hash); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Authenticate(ctx, login.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal(err)
	}
	if err := service.sessions.Delete(ctx, hash); err != nil {
		t.Fatal(err)
	}
	if err := service.sessions.Delete(ctx, hash); !errors.Is(err, domain.ErrSessionNotFound) {
		t.Fatal(err)
	}
}

func TestConcurrentRegistration(t *testing.T) {
	service, _ := setupAuth(t)
	start := make(chan struct{})
	results := make(chan error, 4)
	var group sync.WaitGroup
	for range cap(results) {
		group.Go(func() {
			<-start
			_, err := service.Register(t.Context(), "concurrent", "password")
			results <- err
		})
	}
	close(start)
	group.Wait()
	close(results)
	count := 0
	for err := range results {
		switch {
		case err == nil:
			count++
		case errors.Is(err, domain.ErrLoginTaken):
		default:
			t.Fatal(err)
		}
	}
	if count != 1 {
		t.Fatalf("successful registrations = %d, want 1", count)
	}
}

type failingCredentials struct {
	security.Credentials
	hashError, verifyError, tokenError error
	emptyHash, emptyTokenHash          bool
}

func (c failingCredentials) HashPassword(password string) (string, error) {
	if c.hashError != nil || c.emptyHash {
		return "", c.hashError
	}
	return c.Credentials.HashPassword(password)
}
func (c failingCredentials) VerifyPassword(password, hash string) (bool, error) {
	if c.verifyError != nil {
		return false, c.verifyError
	}
	return c.Credentials.VerifyPassword(password, hash)
}
func (c failingCredentials) GenerateToken() (string, error) {
	if c.tokenError != nil {
		return "", c.tokenError
	}
	return c.Credentials.GenerateToken()
}
func (c failingCredentials) HashToken(token string) string {
	if c.emptyTokenHash {
		return ""
	}
	return c.Credentials.HashToken(token)
}

func TestAuthDependencyFailures(t *testing.T) {
	service, db := setupAuth(t)
	ctx := t.Context()
	problem := errors.New("injected failure")
	if _, err := NewAuthService(service.users, service.sessions, security.Credentials{}, 0); !errors.Is(err, domain.ErrInvalidSession) {
		t.Fatal(err)
	}
	if _, err := NewAuthService(service.users, service.sessions, failingCredentials{hashError: problem}, time.Hour); !errors.Is(err, problem) {
		t.Fatal(err)
	}
	if _, err := service.Register(ctx, "customer1", "password"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		credentials Credentials
		want        error
	}{
		{failingCredentials{hashError: problem}, problem},
		{failingCredentials{emptyHash: true}, domain.ErrInvalidPasswordHash},
	} {
		service.credentials = tc.credentials
		if _, err := service.Register(ctx, "customer2", "password"); !errors.Is(err, tc.want) {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		credentials Credentials
		want        error
	}{
		{failingCredentials{verifyError: problem}, problem},
		{failingCredentials{tokenError: problem}, problem},
		{failingCredentials{emptyTokenHash: true}, domain.ErrInvalidSession},
	} {
		service.credentials = tc.credentials
		if _, err := service.Login(ctx, "customer1", "password"); !errors.Is(err, tc.want) {
			t.Fatal(err)
		}
	}
	service.credentials = security.Credentials{}
	if _, err := db.ExecContext(ctx, "DROP TABLE sessions"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Login(ctx, "customer1", "password"); err == nil || errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := service.Authenticate(ctx, "token"); err == nil || errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unexpected error: %v", err)
	}
	db.Close()
	if _, err := service.Login(ctx, "customer1", "password"); err == nil || errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unexpected error: %v", err)
	}
}
