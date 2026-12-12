package persistence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/KirillBelianskiy/secure-storage/internal/files/domain"
)

type Repository struct{ db *sql.DB }

var _ domain.FileRepository = (*Repository)(nil)

func NewRepository(db *sql.DB) *Repository { return &Repository{db: db} }

func (r *Repository) Create(ctx context.Context, file domain.StoredFile) error {
	result, err := r.db.ExecContext(ctx, `
		INSERT INTO files(id, owner_id, path, storage_key, size, created_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(owner_id, path) DO NOTHING`,
		file.ID, file.OwnerID, file.Path, file.StorageKey, file.Size, file.CreatedAt.UnixNano())
	if err != nil {
		return fmt.Errorf("create file metadata: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count inserted files: %w", err)
	}
	if count == 0 {
		return domain.ErrPathTaken
	}
	return nil
}

const columns = "id, owner_id, path, storage_key, size, created_at"

func (r *Repository) Get(ctx context.Context, id string, ownerID int64) (domain.StoredFile, error) {
	return scanFile(r.db.QueryRowContext(ctx, "SELECT "+columns+" FROM files WHERE id = ? AND owner_id = ? AND deleting = 0", id, ownerID))
}

func (r *Repository) List(ctx context.Context, ownerID int64) ([]domain.StoredFile, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+columns+" FROM files WHERE owner_id = ? AND deleting = 0 ORDER BY path", ownerID)
	if err != nil {
		return nil, fmt.Errorf("list files: %w", err)
	}
	defer rows.Close()

	files := make([]domain.StoredFile, 0)
	for rows.Next() {
		file, err := scanFile(rows)
		if err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read file list: %w", err)
	}
	return files, nil
}

func (r *Repository) BeginDelete(ctx context.Context, id string, ownerID int64) (string, error) {
	// Consume RETURNING within a transaction that has committed before any
	// physical deletion. This also serializes concurrent deletion requests.
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin file deletion: %w", err)
	}
	defer tx.Rollback()

	var key string
	err = tx.QueryRowContext(ctx, "UPDATE files SET deleting = 1 WHERE id = ? AND owner_id = ? RETURNING storage_key", id, ownerID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", domain.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("mark file for deletion: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit file deletion intent: %w", err)
	}
	return key, nil
}

func (r *Repository) Delete(ctx context.Context, id string, ownerID int64) error {
	// A concurrent retry may have already finalized this deletion.
	_, err := r.db.ExecContext(ctx, "DELETE FROM files WHERE id = ? AND owner_id = ? AND deleting = 1", id, ownerID)
	if err != nil {
		return fmt.Errorf("delete file metadata: %w", err)
	}
	return nil
}

func scanFile(row interface{ Scan(...any) error }) (domain.StoredFile, error) {
	var file domain.StoredFile
	var createdAt int64
	err := row.Scan(&file.ID, &file.OwnerID, &file.Path, &file.StorageKey, &file.Size, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.StoredFile{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.StoredFile{}, fmt.Errorf("read file metadata: %w", err)
	}
	file.CreatedAt = time.Unix(0, createdAt).UTC()
	return file, nil
}
