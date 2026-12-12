package domain

import (
	"errors"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

var (
	ErrInvalidPath = errors.New("invalid logical path")
	ErrInvalidFile = errors.New("invalid file metadata")
	ErrNotFound    = errors.New("file not found")
	ErrPathTaken   = errors.New("logical path already exists")
)

type StoredFile struct {
	ID         string
	OwnerID    int64
	Path       string
	StorageKey string
	Size       int64
	CreatedAt  time.Time
}

func ValidatePath(value string) error {
	if len(value) < 2 || len(value) > 1024 || !strings.HasPrefix(value, "/") ||
		!utf8.ValidString(value) || strings.ContainsRune(value, '\\') ||
		strings.ContainsFunc(value, unicode.IsControl) || path.Clean(value) != value {
		return ErrInvalidPath
	}
	return nil
}

func IsFileUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.Version() == 4 && id.Variant() == uuid.RFC4122 && id.String() == value
}

func NewStoredFile(id string, ownerID int64, path, storageKey string, size int64) (StoredFile, error) {
	if err := ValidatePath(path); err != nil {
		return StoredFile{}, err
	}
	if ownerID <= 0 || size < 0 || !IsFileUUID(id) || !IsFileUUID(storageKey) {
		return StoredFile{}, ErrInvalidFile
	}
	return StoredFile{ID: id, OwnerID: ownerID, Path: path, StorageKey: storageKey, Size: size,
		CreatedAt: time.Now().UTC()}, nil
}
