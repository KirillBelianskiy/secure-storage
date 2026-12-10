package symmetric

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
)

type Service struct {
	workers int
}

func NewService(workers int) (*Service, error) {
	if workers < 0 {
		return nil, errors.New("invalid worker count")
	}
	return &Service{workers: workers}, nil
}

func (s Service) Encrypt(ctx context.Context, plaintext, key []byte, config Config) ([]byte, Metadata, error) {
	var dst bytes.Buffer
	metadata, err := s.EncryptStream(ctx, &dst, bytes.NewReader(plaintext), key, config)
	if err != nil {
		return nil, Metadata{}, err
	}
	return dst.Bytes(), metadata, nil
}

func (s Service) Decrypt(ctx context.Context, ciphertext, key []byte, metadata Metadata) ([]byte, error) {
	var dst bytes.Buffer
	if err := s.DecryptStream(ctx, &dst, bytes.NewReader(ciphertext), key, metadata); err != nil {
		return nil, err
	}
	return dst.Bytes(), nil
}

func (s Service) newProcessor(block cipher.Block, metadata Metadata) (*modes.BlockModeProcessor, error) {
	return modes.NewProcessorWithOptions(block, metadata.Mode, metadata.IV, metadata.Delta, modes.Options{
		Workers: s.workers, ConcurrentBlock: true,
	})
}

func newMetadata(config Config, size int) (Metadata, error) {
	metadata := Metadata{
		Version: MetadataVersion, AlgorithmConfig: config.AlgorithmConfig,
		Mode: config.Mode, Padding: config.Padding, Delta: bytes.Clone(config.Delta),
	}
	if config.RC5 != nil {
		params := *config.RC5
		metadata.RC5 = &params
	}
	if config.Mode != modes.ECB {
		metadata.IV = make([]byte, size)
		if _, err := io.ReadFull(rand.Reader, metadata.IV); err != nil {
			return Metadata{}, err
		}
	}
	if config.Mode == modes.CTR || config.Mode == modes.RandomDelta {
		metadata.IV[0] &= 0x7f
	}
	if config.Mode == modes.RandomDelta && len(metadata.Delta) == 0 {
		metadata.Delta = make([]byte, size)
		var random [1]byte
		if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
			return Metadata{}, err
		}
		metadata.Delta[size-1] = (random[0] & 0x0f) + 1
	}
	return metadata, nil
}

func validateIO(ctx context.Context, dst io.Writer, src io.Reader) error {
	if ctx == nil || dst == nil || src == nil {
		return errors.New("context, writer and reader are required")
	}
	return ctx.Err()
}
