package database

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestUpgradeAndConstraints(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "test.db")
	db, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	script, err := migrations.ReadFile("migrations/001_identity.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, string(script)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO users VALUES (1, 'legacyuser', 'hash', 1234)"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for range 2 {
		if err := Migrate(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE login = 'legacyuser' AND created_at = 1234").Scan(&count); err != nil || count != 1 {
		t.Fatalf("legacy data missing: %d, %v", count, err)
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&count); err != nil || count != 2 {
		t.Fatalf("migration ledger: %d, %v", count, err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO users VALUES (2, 'legacyuser', 'hash', 1234)"); !IsUniqueViolation(err) {
		t.Fatalf("expected SQLite unique violation, got %v", err)
	}
	// Force the pool to open a second physical connection.
	db.SetMaxOpenConns(2)
	first, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	for _, conn := range []*sql.Conn{first, second} {
		var timeout, foreignKeys int
		if err := conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil || foreignKeys != 1 {
			t.Fatalf("foreign_keys = %d, %v", foreignKeys, err)
		}
		if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&timeout); err != nil || timeout != 5000 {
			t.Fatalf("busy_timeout = %d, %v", timeout, err)
		}
	}
	if _, err := second.ExecContext(ctx, "INSERT INTO sessions VALUES ('token', 999, 1, 2)"); err == nil {
		t.Fatal("foreign key accepted nonexistent user")
	}
}

func TestMigrationRollbackAndCancelledOpen(t *testing.T) {
	ctx := t.Context()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if db, err := OpenSQLite(cancelled, ":memory:"); !errors.Is(err, context.Canceled) {
		if db != nil {
			db.Close()
		}
		t.Fatalf("expected cancellation, got %v", err)
	}
	db, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := applyMigration(ctx, db, "bad migration", "CREATE TABLE partial (id INTEGER); INSERT INTO missing VALUES (1);"); err == nil {
		t.Fatal("broken migration succeeded")
	}
	var count int
	for _, query := range []string{
		"SELECT COUNT(*) FROM sqlite_schema WHERE name = 'partial'",
		"SELECT COUNT(*) FROM schema_migrations WHERE version = 'bad migration'",
	} {
		if err := db.QueryRowContext(ctx, query).Scan(&count); err != nil || count != 0 {
			t.Fatalf("migration wrote partial data: %d, %v", count, err)
		}
	}
}
