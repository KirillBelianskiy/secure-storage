package symmetric

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
)

const chunkSize = 64 * 1024

func (s Service) EncryptStream(ctx context.Context, dst io.Writer, src io.Reader, key []byte, config Config) (Metadata, error) {
	if err := validateIO(ctx, dst, src); err != nil {
		return Metadata{}, err
	}
	operation, err := s.PrepareEncryption(ctx, key, config)
	if err != nil {
		return Metadata{}, err
	}
	size, err := operation.EncryptStream(ctx, dst, src)
	if err != nil {
		return Metadata{}, err
	}
	return Metadata{Parameters: operation.Parameters(), OriginalSize: size}, nil
}

// EncryptStream consumes the prepared operation and returns the plaintext size.
// On error, the caller must discard any ciphertext it has already received.
func (e *Encryption) EncryptStream(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	if err := validateIO(ctx, dst, src); err != nil {
		return 0, err
	}
	if e.processor == nil || !e.started.CompareAndSwap(false, true) {
		return 0, errors.New("encryption stream is uninitialized or already used")
	}
	config := e.parameters.Config
	var originalSize int64

	buffer := make([]byte, chunkSize)
	for {
		n, readErr := readChunk(ctx, src, buffer)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return 0, fmt.Errorf("read plaintext: %w", readErr)
		}
		if int64(n) > math.MaxInt64-originalSize {
			return 0, errors.New("plaintext size exceeds metadata limit")
		}
		originalSize += int64(n)
		input := buffer[:n]
		if readErr != nil && config.Mode.RequiresFullBlocks() {
			var err error
			input, err = padding.Pad(input, e.blockSize, config.Padding)
			if err != nil {
				return 0, err
			}
		}
		output, err := e.processor.TransformContext(ctx, input, false)
		if err != nil {
			return 0, err
		}
		if err := writeChunk(ctx, dst, output); err != nil {
			return 0, fmt.Errorf("write ciphertext: %w", err)
		}
		if readErr != nil {
			return originalSize, nil
		}
	}
}

func (s Service) DecryptStream(ctx context.Context, dst io.Writer, src io.Reader, key []byte, metadata Metadata) error {
	if err := validateIO(ctx, dst, src); err != nil {
		return err
	}
	if metadata.OriginalSize < 0 {
		return errors.New("invalid original size")
	}
	if err := validateModes(metadata.Mode, metadata.Padding); err != nil {
		return err
	}
	block, err := metadata.newBlock(key)
	if err != nil {
		return err
	}
	size := block.BlockSize()
	processor, err := s.newProcessor(block, metadata.Parameters)
	if err != nil {
		return err
	}

	remaining, err := ciphertextSize(metadata, size)
	if err != nil {
		return err
	}
	buffer := make([]byte, chunkSize)
	plainLeft := metadata.OriginalSize
	for {
		input := buffer[:min(remaining, int64(len(buffer)))]
		n, readErr := readChunk(ctx, src, input)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("read ciphertext: %w", readErr)
		}
		remaining -= int64(n)
		if n != len(input) || (readErr != nil && remaining > 0) {
			return fmt.Errorf("read ciphertext: %w", io.ErrUnexpectedEOF)
		}

		output, err := processor.TransformContext(ctx, input, true)
		if err != nil {
			return err
		}
		if remaining == 0 {
			if readErr == nil {
				if err := expectEOF(ctx, src); err != nil {
					return err
				}
			}
			if metadata.Mode.RequiresFullBlocks() {
				output, err = trimPadding(output, size, metadata.Padding, int(plainLeft))
				if err != nil {
					return err
				}
			}
		}
		if err := writeChunk(ctx, dst, output); err != nil {
			return fmt.Errorf("write plaintext: %w", err)
		}
		plainLeft -= int64(len(output))
		if remaining == 0 {
			return nil
		}
	}
}

func ciphertextSize(metadata Metadata, blockSize int) (int64, error) {
	size := metadata.OriginalSize
	if metadata.Mode.RequiresFullBlocks() {
		extra := int64(blockSize) - size%int64(blockSize)
		if metadata.Padding == padding.Zeros && extra == int64(blockSize) {
			return size, nil
		}
		if size > math.MaxInt64-extra {
			return 0, errors.New("ciphertext size exceeds metadata limit")
		}
		size += extra
	}
	return size, nil
}

func trimPadding(output []byte, blockSize int, mode padding.Mode, size int) ([]byte, error) {
	if mode == padding.Zeros {
		for _, value := range output[size:] {
			if value != 0 {
				return nil, errors.New("invalid zero padding")
			}
		}
		return output[:size], nil
	}
	plain, err := padding.Unpad(output, blockSize, mode)
	if err != nil {
		return nil, err
	}
	if len(plain) != size {
		return nil, errors.New("padding disagrees with the original size")
	}
	return plain, nil
}

func expectEOF(ctx context.Context, src io.Reader) error {
	var extra [1]byte
	n, err := readChunk(ctx, src, extra[:])
	if n != 0 {
		return errors.New("ciphertext contains trailing data")
	}
	if !errors.Is(err, io.EOF) {
		return fmt.Errorf("read ciphertext end: %w", err)
	}
	return nil
}

func readChunk(ctx context.Context, src io.Reader, buffer []byte) (int, error) {
	total, emptyReads := 0, 0
	for total < len(buffer) {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := src.Read(buffer[total:])
		if n < 0 || n > len(buffer)-total {
			return total, errors.New("reader returned an invalid count")
		}
		total += n
		if err != nil {
			return total, err
		}
		if n > 0 {
			emptyReads = 0
		} else {
			emptyReads++
			if emptyReads == 100 {
				return total, io.ErrNoProgress
			}
		}
	}
	return total, nil
}

func writeChunk(ctx context.Context, dst io.Writer, output []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(output) == 0 {
		return nil
	}
	n, err := dst.Write(output)
	if err != nil {
		return err
	}
	if n != len(output) {
		return io.ErrShortWrite
	}
	return ctx.Err()
}
