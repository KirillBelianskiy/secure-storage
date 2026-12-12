package storage

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/KirillBelianskiy/secure-storage/internal/files/application"
)

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestStorageLimitsCancellationAndCleanup(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	local, err := NewLocal(dir, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	key := uuid.NewString()
	readError := errors.New("source failed")
	for _, tc := range []struct {
		src  io.Reader
		want error
	}{
		{strings.NewReader("12345"), application.ErrFileTooLarge},
		{io.MultiReader(strings.NewReader("a"), readerFunc(func([]byte) (int, error) { return 0, readError })), readError},
	} {
		if _, err := local.Save(ctx, key, tc.src); !errors.Is(err, tc.want) {
			t.Fatalf("save: %v, want %v", err, tc.want)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	src := readerFunc(func(p []byte) (int, error) {
		cancel()
		return copy(p, "ab"), nil
	})
	if _, err := local.Save(cancelled, key, src); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := local.Open(cancelled, key); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("temporary files remain: %v, %v", entries, err)
	}
	if size, err := local.Save(ctx, key, strings.NewReader("1234")); err != nil || size != 4 {
		t.Fatalf("save at limit: %d, %v", size, err)
	}
	if _, err := local.Save(ctx, key, strings.NewReader("bad")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("attempted overwrite: %v", err)
	}
	content, err := local.Open(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(content)
	content.Close()
	if err != nil || string(data) != "1234" {
		t.Fatalf("open: %q, %v", data, err)
	}
	for range 2 {
		if err := local.Delete(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := local.Open(ctx, key); !errors.Is(err, application.ErrContentMissing) {
		t.Fatal(err)
	}
}

func TestStorageRejectsTraversalAndSymlinks(t *testing.T) {
	ctx := t.Context()
	base := t.TempDir()
	outside := filepath.Join(base, "private")
	if err := os.WriteFile(outside, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "storage")
	local, err := NewLocal(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	if _, err := local.Save(ctx, "../private", strings.NewReader("anything")); err == nil {
		t.Fatal("accepted traversal on save")
	}
	if _, err := local.Open(ctx, outside); err == nil {
		t.Fatal("accepted absolute key")
	}
	if err := local.Delete(ctx, "../private"); err == nil {
		t.Fatal("accepted traversal on delete")
	}
	key := uuid.NewString()
	if err := os.Symlink(outside, filepath.Join(dir, key)); err != nil {
		t.Fatal(err)
	}
	if _, err := local.Open(ctx, key); err == nil {
		t.Fatal("opened symbolic link")
	}
	if err := local.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "private" {
		t.Fatalf("outside file changed: %q, %v", got, err)
	}
}
