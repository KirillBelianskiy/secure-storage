package database

import (
	"context"
	"database/sql"
	_ "embed"
)

//go:embed migrations/001_identity.sql
var identityMigration string

func Migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, identityMigration); err != nil {
		return err
	}
	return tx.Commit()
}
