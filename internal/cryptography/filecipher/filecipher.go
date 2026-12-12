package filecipher

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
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
		var salt [16]byte
		rand.Read(salt[:])
		enc, mac, err := derive(key, salt[:])
		if err != nil {
			return err
		}
		operation, err := f.service.PrepareEncryption(ctx, enc, config)
		if err != nil {
			return err
		}
		meta := symmetric.Metadata{Parameters: operation.Parameters(), OriginalSize: size}
		out := io.MultiWriter(dst, mac)
		if err := writeHeader(out, meta); err != nil {
			return err
		}
		if _, err = out.Write(salt[:]); err != nil {
			return err
		}
		actual, err := operation.EncryptStream(ctx, out, src)
		if err != nil {
			return err
		}
		if actual != size {
			return errors.New("source size changed during encryption")
		}
		_, err = dst.Write(mac.Sum(nil))
		return err
	})
}

func (f FileCipher) DecryptFile(ctx context.Context, srcPath, dstPath string, key []byte) error {
	return transformFile(ctx, srcPath, dstPath, func(src, dst *os.File, size int64) error {
		var salt [16]byte
		if _, err := readHeader(src); err != nil {
			return err
		}
		if _, err := io.ReadFull(src, salt[:]); err != nil {
			return err
		}
		enc, mac, err := derive(key, salt[:])
		if err != nil {
			return err
		}
		end := size - sha256.Size
		var tag [sha256.Size]byte
		if end < 0 {
			return ErrAuthentication
		}
		if _, err = src.ReadAt(tag[:], end); err != nil {
			return err
		}
		section := io.NewSectionReader(src, 0, end)
		buf := make([]byte, 64<<10)
		for pos := int64(0); pos < end; {
			if err := ctx.Err(); err != nil {
				return err
			}
			n, err := io.ReadFull(section, buf[:min(int64(len(buf)), end-pos)])
			if err != nil {
				return err
			}
			mac.Write(buf[:n])
			pos += int64(n)
		}
		if !hmac.Equal(mac.Sum(nil), tag[:]) {
			return ErrAuthentication
		}

		// Authenticate the bytes actually decrypted as well, even if the input changes.
		mac.Reset()
		verified := io.TeeReader(io.NewSectionReader(src, 0, end), mac)
		meta, err := readHeader(verified)
		if err != nil {
			return err
		}
		if _, err = io.ReadFull(verified, salt[:]); err != nil {
			return err
		}
		if err := f.service.DecryptStream(ctx, dst, verified, enc, meta); err != nil {
			return err
		}
		if !hmac.Equal(mac.Sum(nil), tag[:]) {
			return ErrAuthentication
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

var ErrAuthentication = errors.New("неверный ключ или повреждённый контейнер")

func derive(key, salt []byte) ([]byte, hash.Hash, error) {
	if len(key) == 0 || len(key) > 255 {
		return nil, nil, errors.New("недопустимая длина ключа")
	}
	enc, err := hkdf.Key(sha256.New, key, salt, "SSFC/v2/encryption", len(key))
	if err != nil {
		return nil, nil, err
	}
	auth, err := hkdf.Key(sha256.New, key, salt, "SSFC/v2/authentication", sha256.Size)
	if err != nil {
		return nil, nil, err
	}
	return enc, hmac.New(sha256.New, auth), nil
}
