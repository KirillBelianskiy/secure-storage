// Command playground demonstrates a disposable local round trip.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/filecipher"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
)

func main() {
	if err := demo(); err != nil {
		log.Fatal(err)
	}
	fmt.Println("RC5: исходный и восстановленный файлы совпадают")
}

func demo() error {
	dir, err := os.MkdirTemp("", "ssfc-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	src, box, dst := filepath.Join(dir, "input"), filepath.Join(dir, "container"), filepath.Join(dir, "output")
	plain := []byte("Secure Storage")
	if err := os.WriteFile(src, plain, 0600); err != nil {
		return err
	}
	key := make([]byte, 16)
	rand.Read(key)
	cfg := symmetric.Config{
		AlgorithmConfig: symmetric.AlgorithmConfig{Algorithm: symmetric.RC5, RC5: &symmetric.RC5Params{W: 32, R: 12, B: 16}},
		Mode:            modes.CBC, Padding: padding.PKCS7,
	}
	ctx := context.Background()
	var fc filecipher.FileCipher
	if err := fc.EncryptFile(ctx, src, box, cfg, key); err != nil {
		return err
	}
	if err := fc.DecryptFile(ctx, box, dst, key); err != nil {
		return err
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		return err
	}
	if !bytes.Equal(plain, got) {
		return errors.New("round trip failed")
	}
	return nil
}
