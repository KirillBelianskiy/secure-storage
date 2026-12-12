package config

import (
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Addr          string
	DatabasePath  string
	StoragePath   string
	SessionTTL    time.Duration
	MaxUploadSize int64
}

func Load() (Config, error) {
	cfg := Config{
		Addr:         env("SERVER_ADDR", "127.0.0.1:8080"),
		DatabasePath: env("DATABASE_PATH", "./data/secure-storage.db"),
		StoragePath:  env("STORAGE_PATH", "./storage"),
	}
	if _, _, err := net.SplitHostPort(cfg.Addr); err != nil {
		return Config{}, fmt.Errorf("invalid SERVER_ADDR: %w", err)
	}
	ttl, err := time.ParseDuration(env("SESSION_TTL", "24h"))
	if err != nil || ttl <= 0 {
		return Config{}, fmt.Errorf("SESSION_TTL must be a positive Go duration")
	}
	cfg.SessionTTL = ttl

	size, err := strconv.ParseInt(env("MAX_UPLOAD_SIZE", "67108864"), 10, 64)
	if err != nil || size <= 0 || size > math.MaxInt64-(64<<10) {
		return Config{}, fmt.Errorf("MAX_UPLOAD_SIZE must be a positive byte count with room for multipart headers")
	}
	cfg.MaxUploadSize = size
	return cfg, nil
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
