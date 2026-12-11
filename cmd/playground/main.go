package main

import (
	"context"
	"log"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/filecipher"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
)

func main() {
	ctx := context.Background()

	fc, err := filecipher.New(8)
	if err != nil {
		log.Fatal(err)
	}

	key := []byte("1234567890123456")

	config := symmetric.Config{
		Algorithm: symmetric.RC5,
		RC5: &symmetric.RC5Params{
			W: 32,
			R: 12,
			B: 16,
		},
		Mode:    modes.CBC,
		Padding: padding.PKCS7,
	}

	err = fc.EncryptFile(
		ctx,
		"input.txt",
		"encrypted.bin",
		config,
		key,
	)
	if err != nil {
		log.Fatal(err)
	}

	err = fc.DecryptFile(
		ctx,
		"encrypted.bin",
		"decrypted.txt",
		key,
	)
	if err != nil {
		log.Fatal(err)
	}
}
