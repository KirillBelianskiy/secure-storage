package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/KirillBelianskiy/secure-storage/internal/files/application"
	"github.com/KirillBelianskiy/secure-storage/internal/files/domain"
)

type Local struct {
	root    *os.Root
	maxSize int64
}

var _ application.FileStorage = (*Local)(nil)

func NewLocal(path string, maxSize int64) (*Local, error) {
	if maxSize <= 0 || maxSize == math.MaxInt64 {
		return nil, errors.New("invalid file size limit")
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, fmt.Errorf("create storage directory: %w", err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("open storage directory: %w", err)
	}
	return &Local{root: root, maxSize: maxSize}, nil
}

func (s *Local) Close() error { return s.root.Close() }

func checkKey(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !domain.IsFileUUID(key) {
		return errors.New("invalid storage key")
	}
	return nil
}

func (s *Local) Save(ctx context.Context, key string, src io.Reader) (_ int64, err error) {
	if err := checkKey(ctx, key); err != nil {
		return 0, err
	}
	temp := ".upload-" + key
	file, err := s.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, fmt.Errorf("create temporary upload: %w", err)
	}
	published := false
	defer func() {
		_ = file.Close()
		if cleanupErr := s.root.Remove(temp); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("remove temporary upload: %w", cleanupErr))
			if published {
				err = errors.Join(err, s.root.Remove(key))
			}
		}
	}()

	size, err := io.Copy(file, io.LimitReader(contextReader{ctx, src}, s.maxSize+1))
	if err != nil {
		return 0, fmt.Errorf("write upload: %w", err)
	}
	if size > s.maxSize {
		return 0, application.ErrFileTooLarge
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := file.Sync(); err != nil {
		return 0, fmt.Errorf("sync upload: %w", err)
	}
	if err := file.Close(); err != nil {
		return 0, fmt.Errorf("close upload: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	// Link publishes the completed file atomically and fails if the name exists.
	if err := s.root.Link(temp, key); err != nil {
		return 0, fmt.Errorf("publish upload: %w", err)
	}
	published = true
	return size, nil
}

func (s *Local) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := checkKey(ctx, key); err != nil {
		return nil, err
	}
	entry, err := s.root.Lstat(key)
	if errors.Is(err, os.ErrNotExist) {
		return nil, application.ErrContentMissing
	}
	if err != nil {
		return nil, fmt.Errorf("inspect stored file: %w", err)
	}
	if !entry.Mode().IsRegular() {
		return nil, errors.New("stored content is not a regular file")
	}
	file, err := s.root.Open(key)
	if errors.Is(err, os.ErrNotExist) {
		return nil, application.ErrContentMissing
	}
	if err != nil {
		return nil, fmt.Errorf("open stored file: %w", err)
	}
	current, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("stat stored file: %w", err)
	}
	if !os.SameFile(entry, current) {
		file.Close()
		return nil, errors.New("stored content changed during open")
	}
	return &readCloser{contextReader{ctx, file}, file}, nil
}

func (s *Local) Delete(ctx context.Context, key string) error {
	if err := checkKey(ctx, key); err != nil {
		return err
	}
	if err := s.root.Remove(key); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stored file: %w", err)
	}
	return nil
}

type contextReader struct {
	ctx context.Context
	src io.Reader
}

func (r contextReader) Read(buffer []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(buffer)
}

type readCloser struct {
	contextReader
	io.Closer
}
