package symmetric

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"sync/atomic"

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

func (s Service) newProcessor(block cipher.Block, parameters Parameters) (*modes.BlockModeProcessor, error) {
	return modes.NewProcessorWithOptions(block, parameters.Mode, parameters.IV, parameters.Delta, modes.Options{
		Workers: s.workers, ConcurrentBlock: true,
	})
}

// Encryption is a prepared, single-use encryption stream. Its parameters
// are available before reading plaintext, so callers can transmit them first.
type Encryption struct {
	parameters Parameters
	processor  *modes.BlockModeProcessor
	blockSize  int
	started    *atomic.Bool
}

func (s Service) PrepareEncryption(ctx context.Context, key []byte, config Config) (*Encryption, error) {
	if ctx == nil {
		return nil, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateModes(config.Mode, config.Padding); err != nil {
		return nil, err
	}
	block, err := config.newBlock(key)
	if err != nil {
		return nil, err
	}
	size := block.BlockSize()
	parameters, err := newParameters(config, size)
	if err != nil {
		return nil, err
	}
	processor, err := s.newProcessor(block, parameters)
	if err != nil {
		return nil, err
	}
	return &Encryption{parameters: parameters, processor: processor, blockSize: size, started: new(atomic.Bool)}, nil
}

// Parameters returns a copy independent of the prepared stream.
func (e *Encryption) Parameters() Parameters {
	return e.parameters.clone()
}

func (p Parameters) clone() Parameters {
	p.IV = bytes.Clone(p.IV)
	p.Delta = bytes.Clone(p.Delta)
	if p.RC5 != nil {
		params := *p.RC5
		p.RC5 = &params
	}
	return p
}

func newParameters(config Config, size int) (Parameters, error) {
	parameters := (Parameters{Config: config}).clone()
	if config.Mode != modes.ECB {
		parameters.IV = make([]byte, size)
		if _, err := io.ReadFull(rand.Reader, parameters.IV); err != nil {
			return Parameters{}, err
		}
	}
	if config.Mode == modes.CTR || config.Mode == modes.RandomDelta {
		parameters.IV[0] &= 0x7f
	}
	if config.Mode == modes.RandomDelta && len(parameters.Delta) == 0 {
		parameters.Delta = make([]byte, size)
		var random [1]byte
		if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
			return Parameters{}, err
		}
		parameters.Delta[size-1] = (random[0] & 0x0f) + 1
	}
	return parameters, nil
}

func validateIO(ctx context.Context, dst io.Writer, src io.Reader) error {
	if ctx == nil || dst == nil || src == nil {
		return errors.New("context, writer and reader are required")
	}
	return ctx.Err()
}
