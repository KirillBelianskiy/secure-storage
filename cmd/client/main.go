package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/KirillBelianskiy/secure-storage/internal/client/application"
	"github.com/KirillBelianskiy/secure-storage/internal/client/cli"
	"github.com/KirillBelianskiy/secure-storage/internal/client/transport"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/filecipher"
)

func main() {
	address := flag.String("server", "http://127.0.0.1:8080", "URL сервера")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *address); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, address string) error {
	api, err := transport.New(address, nil)
	if err != nil {
		return err
	}
	cipher, err := filecipher.New(2)
	if err != nil {
		return err
	}
	return cli.Run(ctx, terminal{ctx}, os.Stdout, hide, application.Files{API: api, Cipher: cipher})
}
