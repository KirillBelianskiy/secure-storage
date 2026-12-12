package domain

import (
	"errors"
	"strings"
	"testing"
)

const id = "550e8400-e29b-41d4-a716-446655440000"

func TestLogicalPath(t *testing.T) {
	for _, path := range []string{"", "/", "relative", "/a/..", "/a/../b", "/a/.", "/a/./b", "//a", "/a//b", "/a/b/", "/a\\b", "/a\x00b", "/a\xffb", "/" + strings.Repeat("x", 1024)} {
		if err := ValidatePath(path); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("%q: %v", path, err)
		}
	}
	for _, path := range []string{"/file", "/documents/.hidden", "/документы/отчёт.pdf", "/file name"} {
		if err := ValidatePath(path); err != nil {
			t.Errorf("%q: %v", path, err)
		}
	}
}

func TestStoredFile(t *testing.T) {
	for _, tc := range []struct {
		id, key     string
		owner, size int64
	}{{"bad", id, 1, 0}, {id, "../key", 1, 0}, {id, id, 0, 0}, {id, id, 1, -1}} {
		if _, err := NewStoredFile(tc.id, tc.owner, "/file", tc.key, tc.size); !errors.Is(err, ErrInvalidFile) {
			t.Fatal(err)
		}
	}
	if _, err := NewStoredFile(id, 1, "/", id, 0); !errors.Is(err, ErrInvalidPath) {
		t.Fatal(err)
	}
	file, err := NewStoredFile(id, 1, "/file", id, 0)
	if err != nil || file.ID != id || file.OwnerID != 1 || file.Path != "/file" ||
		file.StorageKey != id || file.Size != 0 || file.CreatedAt.IsZero() {
		t.Fatalf("file = %+v, %v", file, err)
	}
}
