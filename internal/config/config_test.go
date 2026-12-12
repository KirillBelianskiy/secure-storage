package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	for _, key := range []string{"SERVER_ADDR", "DATABASE_PATH", "STORAGE_PATH", "SESSION_TTL", "MAX_UPLOAD_SIZE"} {
		t.Setenv(key, "")
	}
	got, err := Load()
	want := Config{"127.0.0.1:8080", "./data/secure-storage.db", "./storage", 24 * time.Hour, 64 << 20}
	if err != nil || got != want {
		t.Fatalf("default config = %+v, %v", got, err)
	}

	values := map[string]string{
		"SERVER_ADDR":     "[::1]:9000",
		"DATABASE_PATH":   "db/my data.db",
		"STORAGE_PATH":    "new-storage",
		"SESSION_TTL":     "15m",
		"MAX_UPLOAD_SIZE": "539",
	}
	for key, value := range values {
		t.Setenv(key, value)
	}
	got, err = Load()
	want = Config{"[::1]:9000", "db/my data.db", "new-storage", 15 * time.Minute, 539}
	if err != nil || got != want {
		t.Fatalf("custom config = %+v, %v", got, err)
	}

	for _, tc := range [][2]string{{"SERVER_ADDR", "localhost"}, {"SESSION_TTL", "0s"}, {"SESSION_TTL", "wrong"},
		{"MAX_UPLOAD_SIZE", "-1"}, {"MAX_UPLOAD_SIZE", "9223372036854775807"}, {"MAX_UPLOAD_SIZE", "huge"}} {
		t.Setenv(tc[0], tc[1])
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc[0]) {
			t.Errorf("%s = %q: %v", tc[0], tc[1], err)
		}
		t.Setenv(tc[0], values[tc[0]])
	}
}
