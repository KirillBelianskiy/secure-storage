package filecipher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
)

var testKey = []byte("0123456789abcdef")
var macGuffin = symmetric.AlgorithmConfig{Algorithm: symmetric.MacGuffin}

func putFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func getFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func checkNoTemp(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, ".secure-storage-*"))
	if err != nil || len(matches) > 0 {
		t.Fatalf("remaining temporary files %v: %v", matches, err)
	}
}

func TestAllFileCombinations(t *testing.T) {
	f, err := New(4)
	if err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []symmetric.AlgorithmConfig{
		macGuffin,
		{Algorithm: symmetric.RC5, RC5: &symmetric.RC5Params{W: 32, R: 16, B: 16}},
	} {
		for mode := modes.ECB; mode <= modes.RandomDelta; mode++ {
			for pad := padding.Zeros; pad <= padding.ISO10126; pad++ {
				t.Run(fmt.Sprintf("%s/mode%d/pad%d", algorithm.Algorithm, mode, pad), func(t *testing.T) {
					dir := t.TempDir()
					src, encrypted, dst := filepath.Join(dir, "plain"), filepath.Join(dir, "encrypted"), filepath.Join(dir, "restored")
					cfg := symmetric.Config{AlgorithmConfig: algorithm, Mode: mode, Padding: pad}
					if mode == modes.RandomDelta {
						cfg.Delta = []byte{0, 0, 0, 0, 0, 0, 0, 3}
					}
					for _, input := range [][]byte{nil, {0xff, 0xfe, 0, 0, 0}, bytes.Repeat([]byte{1, 0}, 12)} {
						putFile(t, src, input)
						if err := f.EncryptFile(t.Context(), src, encrypted, cfg, testKey); err != nil {
							t.Fatal(err)
						}
						if err := f.DecryptFile(t.Context(), encrypted, dst, testKey); err != nil {
							t.Fatal(err)
						}
						if got := getFile(t, dst); !bytes.Equal(got, input) {
							t.Fatalf("got %x, want %x", got, input)
						}
					}
					checkNoTemp(t, dir)
				})
			}
		}
	}
}

func TestLargeFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "input")
	input, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	fixture := bytes.Repeat([]byte{0xac, 0x01, 0, 0}, 2048)
	want := sha256.New()
	out := io.MultiWriter(input, want)
	for range 512 {
		if _, err := out.Write(fixture); err != nil {
			t.Fatal(err)
		}
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	encrypted, dst := filepath.Join(dir, "encrypted"), filepath.Join(dir, "restored")
	cfg := symmetric.Config{
		AlgorithmConfig: symmetric.AlgorithmConfig{Algorithm: symmetric.RC5, RC5: &symmetric.RC5Params{W: 64, R: 16, B: 16}},
		Mode:            modes.CBC, Padding: padding.PKCS7,
	}
	one, err := New(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := one.EncryptFile(t.Context(), src, encrypted, cfg, testKey); err != nil {
		t.Fatal(err)
	}
	parallel, err := New(4)
	if err != nil {
		t.Fatal(err)
	}
	if err := parallel.DecryptFile(t.Context(), encrypted, dst, testKey); err != nil {
		t.Fatal(err)
	}
	restored, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	got := sha256.New()
	n, err := io.Copy(got, restored)
	if err != nil || n != 4<<20 || !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
		t.Fatalf("large file was not restored: read %d bytes, error = %v", n, err)
	}
	checkNoTemp(t, dir)
}

func TestRejectCorruptFiles(t *testing.T) {
	dir := t.TempDir()
	plain, encrypted, dst := filepath.Join(dir, "plain"), filepath.Join(dir, "encrypted"), filepath.Join(dir, "output")
	putFile(t, plain, bytes.Repeat([]byte{1, 2, 0}, 50000))
	config := symmetric.Config{AlgorithmConfig: macGuffin, Mode: modes.RandomDelta}
	f := FileCipher{}
	if err := f.EncryptFile(t.Context(), plain, encrypted, config, testKey); err != nil {
		t.Fatal(err)
	}
	valid := getFile(t, encrypted)
	for _, tc := range []struct {
		name string
		edit func([]byte) []byte
	}{
		{"header", func(data []byte) []byte { return data[:prefixSize] }},
		{"mode", func(data []byte) []byte { data[prefixSize+1] = 255; return data }},
		{"padding", func(data []byte) []byte { data[prefixSize+2] = 255; return data }},
		{"IV", func(data []byte) []byte { data[prefixSize+11]--; data[prefixSize+12]++; return data }},
		{"delta", func(data []byte) []byte {
			clear(data[prefixSize+fixedHeader+8 : prefixSize+fixedHeader+16])
			return data
		}},
		{"truncated ciphertext", func(data []byte) []byte { return data[:len(data)-1] }},
		{"trailing ciphertext", func(data []byte) []byte { return append(data, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			putFile(t, encrypted, tc.edit(bytes.Clone(valid)))
			sentinel := []byte("existing output")
			putFile(t, dst, sentinel)
			if err := f.DecryptFile(t.Context(), encrypted, dst, testKey); err == nil {
				t.Fatal("accepted corrupt container")
			}
			if !bytes.Equal(getFile(t, dst), sentinel) {
				t.Fatal("damaged the existing destination")
			}
			checkNoTemp(t, dir)
		})
	}
	// Ciphertext written before a late error must also disappear when there
	// was no previous destination.
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	if err := f.DecryptFile(t.Context(), encrypted, dst, testKey); err == nil {
		t.Fatal("accepted trailing ciphertext")
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("output unexpectedly published: %v", err)
	}
	checkNoTemp(t, dir)
}

func TestSameFile(t *testing.T) {
	dir := t.TempDir()
	original := []byte("input")
	src, hard, link := filepath.Join(dir, "plain"), filepath.Join(dir, "hard"), filepath.Join(dir, "symlink")
	putFile(t, src, original)
	if err := os.Link(src, hard); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, link); err != nil {
		t.Fatal(err)
	}
	f := FileCipher{}
	config := symmetric.Config{AlgorithmConfig: macGuffin, Mode: modes.CBC}
	for _, dst := range []string{src, hard, link} {
		if err := f.EncryptFile(t.Context(), src, dst, config, testKey); err == nil {
			t.Fatalf("accepted alias %s", dst)
		}
		if !bytes.Equal(getFile(t, dst), original) {
			t.Fatalf("source alias %s was modified", dst)
		}
	}
	checkNoTemp(t, dir)
}

func TestFilesystemFailures(t *testing.T) {
	if _, err := New(-1); err == nil {
		t.Fatal("accepted negative worker count")
	}
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "plain"), filepath.Join(dir, "output")
	putFile(t, src, []byte("input"))
	putFile(t, dst, []byte("previous"))
	f := FileCipher{}
	config := symmetric.Config{AlgorithmConfig: macGuffin}
	for _, tc := range []struct {
		name, src, dst string
		key            []byte
	}{
		{"missing source", filepath.Join(dir, "missing"), dst, testKey},
		{"directory source", dir, dst, testKey},
		{"missing destination directory", src, filepath.Join(dir, "missing", "output"), testKey},
		{"directory destination", src, dir, testKey},
		{"invalid key", src, dst, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := f.EncryptFile(t.Context(), tc.src, tc.dst, config, tc.key); err == nil {
				t.Fatal("expected an error")
			}
			if !bytes.Equal(getFile(t, dst), []byte("previous")) {
				t.Fatal("output changed")
			}
			checkNoTemp(t, dir)
		})
	}
	if err := f.EncryptFile(nil, src, dst, config, testKey); err == nil {
		t.Fatal("accepted a nil context")
	}
}

func TestCancelAndCleanup(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "plain"), filepath.Join(dir, "output")
	putFile(t, src, []byte("input"))
	putFile(t, dst, []byte("existing"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := transformFile(ctx, src, dst, func(_, tmp *os.File, _ int64) error {
		if _, err := tmp.WriteString("partial output"); err != nil {
			return err
		}
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if err := (FileCipher{}).DecryptFile(ctx, src, dst, testKey); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if got := getFile(t, dst); string(got) != "existing" {
		t.Fatalf("destination changed: %q", got)
	}
	checkNoTemp(t, dir)
}

func TestAuthenticatedContainer(t *testing.T) {
	dir := t.TempDir()
	src, box, out := dir+"/in", dir+"/box", dir+"/out"
	putFile(t, src, []byte("payload"))
	f := FileCipher{}
	if err := f.EncryptFile(t.Context(), src, box, symmetric.Config{AlgorithmConfig: macGuffin, Mode: modes.CTR}, testKey); err != nil {
		t.Fatal(err)
	}
	if err := f.DecryptFile(t.Context(), box, out, make([]byte, 16)); !errors.Is(err, ErrAuthentication) {
		t.Fatal(err)
	}
	valid := getFile(t, box)
	for _, i := range []int{4, prefixSize + fixedHeader, len(valid) - 33, len(valid) - 1} {
		b := bytes.Clone(valid)
		b[i] ^= 1
		if i == 4 {
			b[i] = 1
		}
		putFile(t, box, b)
		err := f.DecryptFile(t.Context(), box, out, testKey)
		if err == nil || i != 4 && !errors.Is(err, ErrAuthentication) {
			t.Fatalf("offset %d: %v", i, err)
		}
		if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("published invalid output")
		}
		checkNoTemp(t, dir)
	}
}
