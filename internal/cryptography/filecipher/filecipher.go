package filecipher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
)

type FileCipher struct {
	service symmetric.Service
}

func New(workers int) (*FileCipher, error) {
	service, err := symmetric.NewService(workers)
	if err != nil {
		return nil, err
	}
	return &FileCipher{service: *service}, nil
}

func (f FileCipher) EncryptFile(ctx context.Context, srcPath, dstPath string, config symmetric.Config, key []byte) error {
	return transformFile(ctx, srcPath, dstPath, func(src, dst *os.File, size int64) error {
		operation, err := f.service.PrepareEncryption(ctx, key, config)
		if err != nil {
			return err
		}
		meta := symmetric.Metadata{Parameters: operation.Parameters(), OriginalSize: size}
		if err := writeHeader(dst, meta); err != nil {
			return err
		}
		actual, err := operation.EncryptStream(ctx, dst, src)
		if err != nil {
			return err
		}
		if actual != size {
			return errors.New("source size changed during encryption")
		}
		return nil
	})
}

func (f FileCipher) DecryptFile(ctx context.Context, srcPath, dstPath string, key []byte) error {
	return transformFile(ctx, srcPath, dstPath, func(src, dst *os.File, _ int64) error {
		meta, err := readHeader(src)
		if err != nil {
			return err
		}
		if err := f.service.DecryptStream(ctx, dst, src, key, meta); err != nil {
			return err
		}
		info, err := dst.Stat()
		if err != nil {
			return fmt.Errorf("stat decrypted output: %w", err)
		}
		if info.Size() != meta.OriginalSize {
			return errors.New("decrypted size disagrees with container header")
		}
		return nil
	})
}

func transformFile(ctx context.Context, srcPath, dstPath string, transform func(src, dst *os.File, size int64) error) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	entry, err := os.Stat(srcPath)
	if err != nil {
		return fmt.Errorf("stat input: %w", err)
	}
	if !entry.Mode().IsRegular() {
		return errors.New("input must be a regular file")
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return fmt.Errorf("stat opened input: %w", err)
	}
	if !os.SameFile(entry, info) || !info.Mode().IsRegular() {
		return errors.New("input changed while opening")
	}
	if err := checkDestination(info, dstPath); err != nil {
		return err
	}

	dst, err := os.CreateTemp(filepath.Dir(dstPath), ".secure-storage-*")
	if err != nil {
		return fmt.Errorf("create temporary output: %w", err)
	}
	published := false
	defer func() {
		if !published {
			_ = dst.Close()
			_ = os.Remove(dst.Name())
		}
	}()
	if err := transform(src, dst, info.Size()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := dst.Sync(); err != nil {
		return fmt.Errorf("sync temporary output: %w", err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("close temporary output: %w", err)
	}
	if err := checkDestination(info, dstPath); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(dst.Name(), dstPath); err != nil {
		return fmt.Errorf("publish output: %w", err)
	}
	published = true
	return nil
}

func checkDestination(src os.FileInfo, dstPath string) error {
	dst, err := os.Stat(dstPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat output: %w", err)
	}
	if os.SameFile(src, dst) {
		return errors.New("input and output refer to the same file")
	}
	return nil
}
