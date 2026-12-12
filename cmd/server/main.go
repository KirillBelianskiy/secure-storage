package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/KirillBelianskiy/secure-storage/internal/config"
	"github.com/KirillBelianskiy/secure-storage/internal/database"
	files "github.com/KirillBelianskiy/secure-storage/internal/files/application"
	filedb "github.com/KirillBelianskiy/secure-storage/internal/files/infrastructure/persistence"
	"github.com/KirillBelianskiy/secure-storage/internal/files/infrastructure/storage"
	identity "github.com/KirillBelianskiy/secure-storage/internal/identity/application"
	identitydb "github.com/KirillBelianskiy/secure-storage/internal/identity/infrastructure/persistence/sqlite"
	"github.com/KirillBelianskiy/secure-storage/internal/identity/infrastructure/security"
	httpapi "github.com/KirillBelianskiy/secure-storage/internal/server/http"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, log); err != nil {
		log.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	dbPath, err := filepath.Abs(cfg.DatabasePath)
	if err != nil {
		return fmt.Errorf("resolve database path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
		return fmt.Errorf("create database directory: %w", err)
	}
	// Pre-create new databases with owner-only permissions.
	dbFile, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDONLY, 0600)
	if err != nil {
		return fmt.Errorf("prepare database file: %w", err)
	}
	if err := dbFile.Close(); err != nil {
		return fmt.Errorf("close prepared database file: %w", err)
	}

	dbURI := url.URL{Scheme: "file", Path: filepath.ToSlash(dbPath)}
	db, err := database.OpenSQLite(ctx, dbURI.String())
	if err != nil {
		return err
	}
	defer db.Close()
	if err := database.Migrate(ctx, db); err != nil {
		return err
	}

	local, err := storage.NewLocal(cfg.StoragePath, cfg.MaxUploadSize)
	if err != nil {
		return err
	}
	defer local.Close()

	auth, err := identity.NewAuthService(identitydb.NewUserRepository(db), identitydb.NewSessionRepository(db), security.Credentials{}, cfg.SessionTTL)
	if err != nil {
		return err
	}
	fileService := files.NewService(filedb.NewRepository(db), local)
	server := &http.Server{
		Handler:           httpapi.NewHandler(auth, fileService, log, cfg.MaxUploadSize),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()
	log.Info("server listening", "address", listener.Addr().String())
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(listener) }()

	select {
	case err := <-stopped:
		return err
	case <-ctx.Done():
		log.Info("server shutting down")
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		err := server.Shutdown(shutdown)
		if err != nil {
			_ = server.Close()
		}
		serveErr := <-stopped
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
		return errors.Join(err, serveErr)
	}
}
