package application

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/KirillBelianskiy/secure-storage/internal/client/transport"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/filecipher"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
	"github.com/KirillBelianskiy/secure-storage/internal/protocol"
)

type Files struct {
	API    *transport.Client
	Cipher *filecipher.FileCipher
}

func (f Files) Upload(ctx context.Context, token, src, path string, config symmetric.Config, key []byte) (protocol.FileResponse, error) {
	var empty protocol.FileResponse
	dir, err := os.MkdirTemp("", "ssfc-*")
	if err != nil {
		return empty, err
	}
	defer os.RemoveAll(dir)
	box := filepath.Join(dir, "container")
	if err := f.Cipher.EncryptFile(ctx, src, box, config, key); err != nil {
		return empty, fmt.Errorf("шифрование: %w", err)
	}
	in, err := os.Open(box)
	if err != nil {
		return empty, err
	}
	defer in.Close()
	return f.API.Upload(ctx, token, path, in)
}

func (f Files) Download(ctx context.Context, token, id, dst string, key []byte) error {
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("выберите новое имя: %w", os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Stage on the destination volume. Link is atomic and never replaces an
	// existing name, including a symlink or another concurrent download.
	dir, err := os.MkdirTemp(filepath.Dir(dst), ".download-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	box, plain := filepath.Join(dir, "container"), filepath.Join(dir, "plain")
	out, err := os.OpenFile(box, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = f.API.Download(ctx, token, id, out)
	if err = errors.Join(err, out.Close()); err != nil {
		return err
	}
	if err = f.Cipher.DecryptFile(ctx, box, plain, key); err != nil {
		return fmt.Errorf("расшифрование: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return os.Link(plain, dst)
}
