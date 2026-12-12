package application_test

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/KirillBelianskiy/secure-storage/internal/database"
	"github.com/KirillBelianskiy/secure-storage/internal/files/application"
	"github.com/KirillBelianskiy/secure-storage/internal/files/domain"
	"github.com/KirillBelianskiy/secure-storage/internal/files/infrastructure/persistence"
	"github.com/KirillBelianskiy/secure-storage/internal/files/infrastructure/storage"
)

func setupFiles(t *testing.T) (*sql.DB, *persistence.Repository, *storage.Local, string) {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	db, err := database.OpenSQLite(ctx, filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := database.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO users VALUES (1, 'user0001', 'hash', 1), (2, 'user0002', 'hash', 1)"); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "files")
	local, err := storage.NewLocal(root, 1024)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { local.Close() })
	return db, persistence.NewRepository(db), local, root
}

type createFailure struct {
	domain.FileRepository
	cancel context.CancelFunc
}

func (r createFailure) Create(ctx context.Context, _ domain.StoredFile) error {
	r.cancel()
	return ctx.Err()
}

type deleteFailure struct {
	application.FileStorage
	err error
}

func (s deleteFailure) Delete(context.Context, string) error { return s.err }

func TestUploadCompensation(t *testing.T) {
	_, repo, local, root := setupFiles(t)
	ctx := t.Context()
	service := application.NewService(repo, local)
	if _, err := service.UploadFile(ctx, 1, "/a/../file", strings.NewReader("abc")); !errors.Is(err, domain.ErrInvalidPath) {
		t.Fatal(err)
	}
	if _, err := service.UploadFile(ctx, 999, "/no-owner", strings.NewReader("abc")); err == nil {
		t.Fatal("foreign key allowed nonexistent owner")
	}
	if _, err := service.UploadFile(ctx, 1, "/large", strings.NewReader(strings.Repeat("x", 1025))); !errors.Is(err, application.ErrFileTooLarge) {
		t.Fatal(err)
	}

	request, cancel := context.WithCancel(ctx)
	defer cancel()
	failingRepo := createFailure{repo, cancel}
	cancelled := application.NewService(failingRepo, local)
	if _, err := cancelled.UploadFile(request, 1, "/cancel", strings.NewReader("abc")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed uploads left content: %v, %v", entries, err)
	}

	problem := errors.New("delete denied")
	broken := application.NewService(repo, deleteFailure{local, problem})
	if _, err := broken.UploadFile(ctx, 999, "/no-owner", strings.NewReader("abc")); !errors.Is(err, problem) {
		t.Fatalf("cleanup failure must be reported: %v", err)
	}
}

func TestDeleteFailuresAndRetry(t *testing.T) {
	db, repo, local, root := setupFiles(t)
	ctx := t.Context()
	normal := application.NewService(repo, local)
	file, err := normal.UploadFile(ctx, 1, "/file", strings.NewReader("secret contents"))
	if err != nil {
		t.Fatal(err)
	}
	if err := normal.DeleteFile(ctx, 2, file.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if _, _, err := normal.DownloadFile(ctx, 2, file.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if err := repo.Delete(ctx, file.ID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Get(ctx, file.ID, 1); err != nil {
		t.Fatal("repository improperly deleted live metadata:", err)
	}

	problem := errors.New("filesystem failure")
	broken := application.NewService(repo, deleteFailure{local, problem})
	if err := broken.DeleteFile(ctx, 1, file.ID); !errors.Is(err, problem) {
		t.Fatal(err)
	}
	if _, _, err := normal.DownloadFile(ctx, 1, file.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if list, err := normal.ListFiles(ctx, 1); err != nil || len(list) != 0 {
		t.Fatalf("pending deletion visible: %v, %v", list, err)
	}
	if _, err := os.Stat(filepath.Join(root, file.StorageKey)); err != nil {
		t.Fatal("file should remain on disk until successful deletion:", err)
	}

	// Simulate failure after physical deletion, then retry after recovery.
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER broken_delete BEFORE DELETE ON files
		BEGIN SELECT RAISE(FAIL, 'delete failed'); END`); err != nil {
		t.Fatal(err)
	}
	if err := normal.DeleteFile(ctx, 1, file.ID); err == nil {
		t.Fatal("expected metadata deletion failure")
	}
	if _, err := os.Stat(filepath.Join(root, file.StorageKey)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := normal.UploadFile(ctx, 1, file.Path, strings.NewReader("replacement")); !errors.Is(err, domain.ErrPathTaken) {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "DROP TRIGGER broken_delete"); err != nil {
		t.Fatal(err)
	}
	if err := normal.DeleteFile(ctx, 1, file.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := normal.UploadFile(ctx, 1, file.Path, strings.NewReader("replacement")); err != nil {
		t.Fatal(err)
	}
}

type openAfterDelete struct {
	application.FileStorage
	beforeOpen func()
}

func (s openAfterDelete) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	s.beforeOpen()
	return s.FileStorage.Open(ctx, key)
}

func TestDownloadRacesWithDeletionAndMissingBlob(t *testing.T) {
	_, repo, local, _ := setupFiles(t)
	ctx := t.Context()
	service := application.NewService(repo, local)
	file, err := service.UploadFile(ctx, 1, "/file", strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	record, reader, err := service.DownloadFile(ctx, 1, file.ID)
	if err != nil || record.ID != file.ID {
		t.Fatalf("download: %+v, %v", record, err)
	}
	defer reader.Close()

	opening := make(chan struct{})
	resume := make(chan struct{})
	gated := application.NewService(repo, openAfterDelete{local, func() {
		close(opening)
		<-resume
	}})
	result := make(chan error, 1)
	go func() {
		_, content, err := gated.DownloadFile(ctx, 1, file.ID)
		if content != nil {
			content.Close()
		}
		result <- err
	}()
	<-opening
	err = service.DeleteFile(ctx, 1, file.ID)
	close(resume)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(reader); err != nil || string(data) != "abc" {
		t.Fatalf("open download interrupted: %q, %v", data, err)
	}

	file, err = service.UploadFile(ctx, 1, "/lost", strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	if err := local.Delete(ctx, file.StorageKey); err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.DownloadFile(ctx, 1, file.ID); !errors.Is(err, application.ErrContentMissing) {
		t.Fatal(err)
	}
}

func TestConcurrentUploadsAndDeletes(t *testing.T) {
	_, repo, local, root := setupFiles(t)
	ctx := t.Context()
	service := application.NewService(repo, local)
	run := func(operation func() error, expected error) {
		t.Helper()
		var group sync.WaitGroup
		start := make(chan struct{})
		out := make(chan error, 8)
		for range cap(out) {
			group.Go(func() {
				<-start
				out <- operation()
			})
		}
		close(start)
		group.Wait()
		close(out)
		successes := 0
		for err := range out {
			if err == nil {
				successes++
			} else if !errors.Is(err, expected) {
				t.Fatalf("unexpected result: %v", err)
			}
		}
		if successes == 0 || (expected == domain.ErrPathTaken && successes != 1) {
			t.Fatalf("unexpected success count: %d", successes)
		}
	}
	run(func() error {
		_, err := service.UploadFile(ctx, 1, "/same", strings.NewReader("abc"))
		return err
	}, domain.ErrPathTaken)
	list, err := service.ListFiles(ctx, 1)
	if err != nil || len(list) != 1 {
		t.Fatalf("concurrent upload metadata: %v, %v", list, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatalf("concurrent upload storage: %v, %v", entries, err)
	}

	run(func() error { return service.DeleteFile(ctx, 1, list[0].ID) }, domain.ErrNotFound)
	entries, err = os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("concurrent delete storage: %v, %v", entries, err)
	}
}
