package domain

import "context"

type FileRepository interface {
	Create(ctx context.Context, file StoredFile) error
	Get(ctx context.Context, id string, ownerID int64) (StoredFile, error)
	List(ctx context.Context, ownerID int64) ([]StoredFile, error)
	// BeginDelete hides a file and returns its storage key, including on retry.
	BeginDelete(ctx context.Context, id string, ownerID int64) (string, error)
	// Delete removes metadata for a file whose deletion has already begun.
	Delete(ctx context.Context, id string, ownerID int64) error
}
