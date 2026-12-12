package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/KirillBelianskiy/secure-storage/internal/database"
	"github.com/KirillBelianskiy/secure-storage/internal/identity/domain"
)

type UserRepository struct{ db *sql.DB }

var _ domain.UserRepository = (*UserRepository)(nil)

func NewUserRepository(db *sql.DB) *UserRepository { return &UserRepository{db: db} }

func (r *UserRepository) Create(ctx context.Context, user *domain.User) error {
	createdAt := user.CreatedAt.Unix()
	result, err := r.db.ExecContext(ctx,
		"INSERT INTO users(login, password_hash, created_at) VALUES (?, ?, ?)",
		user.Login, user.PasswordHash, createdAt)
	if err != nil {
		if database.IsUniqueViolation(err) {
			return domain.ErrLoginTaken
		}
		return fmt.Errorf("create user: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return fmt.Errorf("read new user ID: %w", err)
	}
	user.ID = id
	user.CreatedAt = time.Unix(createdAt, 0).UTC()
	return nil
}

func (r *UserRepository) GetByID(ctx context.Context, id int64) (*domain.User, error) {
	return scanUser(r.db.QueryRowContext(ctx, "SELECT id, login, password_hash, created_at FROM users WHERE id = ?", id))
}

func (r *UserRepository) GetByLogin(ctx context.Context, login string) (*domain.User, error) {
	return scanUser(r.db.QueryRowContext(ctx, "SELECT id, login, password_hash, created_at FROM users WHERE login = ?", login))
}

func scanUser(row *sql.Row) (*domain.User, error) {
	var user domain.User
	var createdAt int64
	if err := row.Scan(&user.ID, &user.Login, &user.PasswordHash, &createdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrUserNotFound
		}
		return nil, fmt.Errorf("get user: %w", err)
	}
	user.CreatedAt = time.Unix(createdAt, 0).UTC()
	return &user, nil
}
