package application

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"

	"github.com/KirillBelianskiy/secure-storage/internal/files/domain"
)

var (
	ErrFileTooLarge   = errors.New("file exceeds upload limit")
	ErrContentMissing = errors.New("stored content missing")
)

type FileStorage interface {
	Save(ctx context.Context, key string, src io.Reader) (int64, error)
	Open(ctx context.Context, key string) (io.ReadCloser, error)
	// Delete succeeds if the key is already absent.
	Delete(ctx context.Context, key string) error
}

type Service struct {
	repo    domain.FileRepository
	storage FileStorage
}

func NewService(repo domain.FileRepository, storage FileStorage) *Service {
	return &Service{repo: repo, storage: storage}
}

func (s *Service) UploadFile(ctx context.Context, ownerID int64, path string, src io.Reader) (domain.StoredFile, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return domain.StoredFile{}, fmt.Errorf("generate file ID: %w", err)
	}
	key, err := uuid.NewRandom()
	if err != nil {
		return domain.StoredFile{}, fmt.Errorf("generate storage key: %w", err)
	}
	file, err := domain.NewStoredFile(id.String(), ownerID, path, key.String(), 0)
	if err != nil {
		return domain.StoredFile{}, err
	}
	file.Size, err = s.storage.Save(ctx, file.StorageKey, src)
	if err != nil {
		return domain.StoredFile{}, err
	}
	if err := s.repo.Create(ctx, file); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if cleanupErr := s.storage.Delete(cleanup, file.StorageKey); cleanupErr != nil {
			return domain.StoredFile{}, fmt.Errorf("cleanup after failed metadata insert (%v): %w", err, cleanupErr)
		}
		return domain.StoredFile{}, err
	}
	return file, nil
}

func (s *Service) DownloadFile(ctx context.Context, ownerID int64, id string) (domain.StoredFile, io.ReadCloser, error) {
	file, err := s.repo.Get(ctx, id, ownerID)
	if err != nil {
		return domain.StoredFile{}, nil, err
	}
	content, err := s.storage.Open(ctx, file.StorageKey)
	if errors.Is(err, ErrContentMissing) {
		// A delete may have started between reading metadata and opening content.
		if _, lookupErr := s.repo.Get(ctx, id, ownerID); lookupErr != nil {
			return domain.StoredFile{}, nil, lookupErr
		}
	}
	if err != nil {
		return domain.StoredFile{}, nil, err
	}
	return file, content, nil
}

func (s *Service) ListFiles(ctx context.Context, ownerID int64) ([]domain.StoredFile, error) {
	return s.repo.List(ctx, ownerID)
}

func (s *Service) DeleteFile(ctx context.Context, ownerID int64, id string) error {
	key, err := s.repo.BeginDelete(ctx, id, ownerID)
	if err != nil {
		return err
	}
	// Once the intent is committed, finish even if the request has gone away.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.storage.Delete(cleanup, key); err != nil {
		return err
	}
	return s.repo.Delete(cleanup, id, ownerID)
}
