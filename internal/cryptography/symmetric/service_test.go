package symmetric

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
)

var testKey = []byte("0123456789abcdef")

func TestAllCombinations(t *testing.T) {
	for _, algorithm := range []AlgorithmConfig{
		{Algorithm: MacGuffin},
		{Algorithm: RC5, RC5: &RC5Params{W: 16, R: 8, B: 5}},
		{Algorithm: RC5, RC5: &RC5Params{W: 32, R: 12, B: 16}},
		{Algorithm: RC5, RC5: &RC5Params{W: 64, R: 20, B: 11}},
	} {
		key, size := testKey, 8
		if algorithm.RC5 != nil {
			key = key[:algorithm.RC5.B]
			size = algorithm.RC5.W / 4
		}
		for mode := modes.ECB; mode <= modes.RandomDelta; mode++ {
			for pad := padding.Zeros; pad <= padding.ISO10126; pad++ {
				name := fmt.Sprintf("%s/%dB/mode%d/pad%d", algorithm.Algorithm, size, mode, pad)
				t.Run(name, func(t *testing.T) {
					s := Service{}
					config := Config{AlgorithmConfig: algorithm, Mode: mode, Padding: pad}
					examples := [][]byte{nil, {0xff, 0, 0}, bytes.Repeat([]byte{0}, size), bytes.Repeat([]byte{1, 2, 0}, 19)}
					for _, want := range examples {
						encrypted, meta, err := s.Encrypt(t.Context(), want, key, config)
						if err != nil {
							t.Fatal(err)
						}
						if meta.OriginalSize != int64(len(want)) || meta.Algorithm != config.Algorithm || meta.Mode != mode || meta.Padding != pad {
							t.Fatalf("unexpected metadata: %+v", meta)
						}
						length := len(want)
						if mode.RequiresFullBlocks() && (pad != padding.Zeros || length%size != 0) {
							length += size - length%size
						}
						if len(encrypted) != length {
							t.Fatalf("ciphertext length %d, want %d", len(encrypted), length)
						}
						plain, err := s.Decrypt(t.Context(), encrypted, key, meta)
						if err != nil || !bytes.Equal(plain, want) {
							t.Fatalf("plaintext %x, want %x, error %v", plain, want, err)
						}
					}
				})
			}
		}
	}
}

type shortReader struct {
	src          *bytes.Reader
	max          int
	eofWithBytes bool
}

func (r *shortReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p[:min(len(p), r.max)])
	if err == nil && r.eofWithBytes && r.src.Len() == 0 {
		err = io.EOF
	}
	return n, err
}

func TestStreaming(t *testing.T) {
	single, err := NewService(1)
	if err != nil {
		t.Fatal(err)
	}
	parallel, err := NewService(4)
	if err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []AlgorithmConfig{
		{Algorithm: RC5, RC5: &RC5Params{W: 64, R: 16, B: 16}},
		{Algorithm: MacGuffin},
	} {
		for mode := modes.ECB; mode <= modes.RandomDelta; mode++ {
			t.Run(fmt.Sprintf("%s/mode%d", algorithm.Algorithm, mode), func(t *testing.T) {
				data := make([]byte, 2*chunkSize+157)
				for i := range data[:len(data)-20] {
					data[i] = byte(i ^ i>>8)
				}
				config := Config{AlgorithmConfig: algorithm, Mode: mode, Padding: padding.Zeros}
				if mode == modes.RandomDelta {
					config.Delta = make([]byte, 8)
					if algorithm.Algorithm == RC5 {
						config.Delta = make([]byte, 16)
					}
					config.Delta[len(config.Delta)-1] = 3
				}
				var ciphertext bytes.Buffer
				src := &shortReader{src: bytes.NewReader(data), max: 239, eofWithBytes: true}
				meta, err := parallel.EncryptStream(t.Context(), &ciphertext, src, testKey, config)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(config.Delta, meta.Delta) {
					t.Fatal("wrong explicit delta")
				}
				expected, err := single.Decrypt(t.Context(), ciphertext.Bytes(), testKey, meta)
				if err != nil || !bytes.Equal(expected, data) {
					t.Fatalf("one-worker decryption failed: %v", err)
				}
				if len(config.Delta) > 0 {
					clear(config.Delta) // The caller's config must not alias metadata.
				}
				var plaintext bytes.Buffer
				src = &shortReader{src: bytes.NewReader(ciphertext.Bytes()), max: 17, eofWithBytes: true}
				err = parallel.DecryptStream(t.Context(), &plaintext, src, testKey, meta)
				if err != nil || !bytes.Equal(plaintext.Bytes(), data) {
					t.Fatalf("streaming decryption failed: %v", err)
				}
			})
		}
	}
}

func TestChunkBoundaryPadding(t *testing.T) {
	s := Service{}
	data := make([]byte, chunkSize)
	for _, size := range []int{chunkSize - 1, chunkSize} {
		for _, withEOF := range []bool{false, true} {
			src := &shortReader{src: bytes.NewReader(data[:size]), max: chunkSize, eofWithBytes: withEOF}
			var encrypted bytes.Buffer
			config := Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}, Mode: modes.CBC, Padding: padding.PKCS7}
			meta, err := s.EncryptStream(t.Context(), &encrypted, src, testKey, config)
			if err != nil {
				t.Fatal(err)
			}
			wantCipherSize := chunkSize
			if size == chunkSize {
				wantCipherSize += 8
			}
			if encrypted.Len() != wantCipherSize {
				t.Fatalf("ciphertext length %d, want %d", encrypted.Len(), wantCipherSize)
			}
			plain, err := s.Decrypt(t.Context(), encrypted.Bytes(), testKey, meta)
			if err != nil || !bytes.Equal(plain, data[:size]) {
				t.Fatalf("failed for size %d, withEOF=%v: %v", size, withEOF, err)
			}
		}
	}
}

func TestInvalidConfig(t *testing.T) {
	s := Service{}
	if _, err := NewService(-1); err == nil {
		t.Fatal("accepted negative worker count")
	}
	for _, tc := range []struct {
		name   string
		config Config
		key    []byte
	}{
		{"unknown algorithm", Config{}, testKey},
		{"missing RC5 params", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: RC5}}, testKey},
		{"alien RC5 params", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin, RC5: &RC5Params{}}}, testKey},
		{"wrong RC5 key size", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: RC5, RC5: &RC5Params{32, 12, 15}}}, testKey},
		{"invalid RC5 word size", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: RC5, RC5: &RC5Params{24, 12, 16}}}, testKey},
		{"invalid RC5 rounds", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: RC5, RC5: &RC5Params{32, -1, 16}}}, testKey},
		{"invalid MacGuffin key", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}}, testKey[:1]},
		{"unknown mode", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}, Mode: 255}, testKey},
		{"unknown padding", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}, Padding: 255}, testKey},
		{"unexpected delta", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}, Mode: modes.CTR, Delta: []byte{1}}, testKey},
		{"short delta", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}, Mode: modes.RandomDelta, Delta: []byte{1}}, testKey},
		{"zero delta", Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}, Mode: modes.RandomDelta, Delta: make([]byte, 8)}, testKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := s.Encrypt(t.Context(), nil, tc.key, tc.config); err == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}

	config := Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}, Mode: modes.RandomDelta, Delta: bytes.Repeat([]byte{0xff}, 8)}
	if _, _, err := s.Encrypt(t.Context(), make([]byte, 17), testKey, config); !errors.Is(err, modes.ErrCounterExhausted) {
		t.Fatalf("expected counter exhaustion, got %v", err)
	}
}

func TestInvalidCiphertextOrMetadata(t *testing.T) {
	s := Service{}
	config := Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}, Mode: modes.CBC, Padding: padding.PKCS7}
	ciphertext, meta, err := s.Encrypt(t.Context(), []byte{1, 2, 3}, testKey, config)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Metadata)
	}{
		{"negative size", func(m *Metadata) { m.OriginalSize = -1 }},
		{"overflowing size", func(m *Metadata) { m.OriginalSize = math.MaxInt64 }},
		{"wrong size", func(m *Metadata) { m.OriginalSize = 4 }},
		{"invalid algorithm", func(m *Metadata) { m.Algorithm = "unknown" }},
		{"invalid mode", func(m *Metadata) { m.Mode = 255 }},
		{"invalid IV", func(m *Metadata) { m.IV = m.IV[:7] }},
		{"invalid padding", func(m *Metadata) { m.Padding = 255 }},
		{"invalid delta", func(m *Metadata) { m.Delta = []byte{1} }},
		{"bad padding bytes", func(m *Metadata) {
			m.IV = bytes.Clone(m.IV)
			m.IV[7] ^= 5 // CBC XOR makes the PKCS7 length zero.
		}},
		{"nonzero zero-padding", func(m *Metadata) { m.Padding = padding.Zeros }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := meta
			tc.edit(&bad)
			if _, err := s.Decrypt(t.Context(), ciphertext, testKey, bad); err == nil {
				t.Fatal("accepted invalid metadata")
			}
		})
	}
	if _, err := s.Decrypt(t.Context(), ciphertext[:len(ciphertext)-1], testKey, meta); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated ciphertext: %v", err)
	}
	if _, err := s.Decrypt(t.Context(), append(ciphertext, 0), testKey, meta); err == nil {
		t.Fatal("accepted trailing ciphertext")
	}
	if _, err := s.Decrypt(t.Context(), ciphertext, testKey[:8], meta); err == nil {
		t.Fatal("accepted wrong key length")
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestStreamErrors(t *testing.T) {
	s := Service{}
	config := Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}, Mode: modes.CTR}
	badIO := errors.New("I/O failure")
	failReader := readerFunc(func([]byte) (int, error) { return 0, badIO })
	emptyReader := readerFunc(func([]byte) (int, error) { return 0, nil })
	invalidReader := readerFunc(func(p []byte) (int, error) { return len(p) + 1, nil })
	failWriter := writerFunc(func([]byte) (int, error) { return 0, badIO })
	shortWriter := writerFunc(func([]byte) (int, error) { return 0, nil })
	for _, tc := range []struct {
		name string
		src  io.Reader
		dst  io.Writer
		want error
	}{
		{"read", failReader, io.Discard, badIO},
		{"no progress", emptyReader, io.Discard, io.ErrNoProgress},
		{"invalid read count", invalidReader, io.Discard, nil},
		{"write", bytes.NewReader([]byte{1}), failWriter, badIO},
		{"short write", bytes.NewReader([]byte{1}), shortWriter, io.ErrShortWrite},
		{"missing reader", nil, io.Discard, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.EncryptStream(t.Context(), tc.dst, tc.src, testKey, config)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}

	ct, meta, err := s.Encrypt(t.Context(), []byte{1}, testKey, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DecryptStream(t.Context(), io.Discard, failReader, testKey, meta); !errors.Is(err, badIO) {
		t.Fatalf("got %v", err)
	}
	src := io.MultiReader(bytes.NewReader(ct), failReader)
	if err := s.DecryptStream(t.Context(), io.Discard, src, testKey, meta); !errors.Is(err, badIO) {
		t.Fatalf("got %v", err)
	}
	if err := s.DecryptStream(t.Context(), failWriter, bytes.NewReader(ct), testKey, meta); !errors.Is(err, badIO) {
		t.Fatalf("got %v", err)
	}
}

func TestCancellation(t *testing.T) {
	s := Service{}
	config := Config{AlgorithmConfig: AlgorithmConfig{Algorithm: MacGuffin}, Mode: modes.CTR}
	data := bytes.Repeat([]byte{1}, chunkSize+1)
	ct, meta, err := s.Encrypt(t.Context(), data, testKey, config)
	if err != nil {
		t.Fatal(err)
	}
	for _, decrypt := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		dst := writerFunc(func(p []byte) (int, error) {
			cancel()
			return len(p), nil
		})
		done := make(chan error, 1)
		go func() {
			if decrypt {
				done <- s.DecryptStream(ctx, dst, bytes.NewReader(ct), testKey, meta)
				return
			}
			_, err := s.EncryptStream(ctx, dst, bytes.NewReader(data), testKey, config)
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("decrypt=%v: got %v", decrypt, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("decrypt=%v: cancelled operation blocked", decrypt)
		}
		cancel()
		if _, _, err := s.Encrypt(ctx, nil, testKey, config); !errors.Is(err, context.Canceled) {
			t.Errorf("pre-cancelled context: got %v", err)
		}
	}
}

func TestConcurrentFiles(t *testing.T) {
	s, err := NewService(4)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data := bytes.Repeat([]byte{byte(i), 1, 0}, chunkSize/2)
			config := Config{AlgorithmConfig: AlgorithmConfig{Algorithm: RC5, RC5: &RC5Params{64, 20, 16}}, Mode: modes.CTR}
			key := bytes.Clone(testKey)
			key[0] = byte(i)
			ct, meta, err := s.Encrypt(t.Context(), data, key, config)
			if err != nil {
				t.Error(err)
				return
			}
			out, err := s.Decrypt(t.Context(), ct, key, meta)
			if err != nil || !bytes.Equal(out, data) {
				t.Errorf("file %d failed: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

func BenchmarkEncryptStream(b *testing.B) {
	for _, algorithm := range []AlgorithmConfig{
		{Algorithm: RC5, RC5: &RC5Params{64, 16, 16}},
		{Algorithm: MacGuffin},
	} {
		for _, size := range []int{4 << 10, 64 << 10, 1 << 20} {
			for _, workers := range []int{1, 4} {
				b.Run(fmt.Sprintf("%s/CTR/%dKiB/w%d", algorithm.Algorithm, size>>10, workers), func(b *testing.B) {
					service, err := NewService(workers)
					if err != nil {
						b.Fatal(err)
					}
					config := Config{AlgorithmConfig: algorithm, Mode: modes.CTR}
					data := make([]byte, size)
					var src bytes.Reader
					b.SetBytes(int64(size))
					b.ReportAllocs()
					for b.Loop() {
						src.Reset(data)
						if _, err := service.EncryptStream(b.Context(), io.Discard, &src, testKey, config); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		}
	}
}

func TestPreparedEncryption(t *testing.T) {
	ctx := t.Context()
	cfg := Config{
		AlgorithmConfig: AlgorithmConfig{Algorithm: RC5, RC5: &RC5Params{W: 64, R: 16, B: 16}},
		Mode:            modes.RandomDelta,
		Delta:           []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7},
	}
	service := Service{}
	operation, err := service.PrepareEncryption(ctx, testKey, cfg)
	if err != nil {
		t.Fatal(err)
	}
	parameters := operation.Parameters()
	detached := operation.Parameters()
	clear(cfg.Delta)
	cfg.RC5.W = 0
	clear(detached.IV)
	clear(detached.Delta)
	detached.RC5.R = 0

	input := bytes.Repeat([]byte{0x15, 0, 0}, 300)
	var ciphertext bytes.Buffer
	n, err := operation.EncryptStream(ctx, &ciphertext, bytes.NewReader(input))
	if err != nil || n != int64(len(input)) {
		t.Fatalf("encrypted %d bytes, error = %v", n, err)
	}
	plain, err := service.Decrypt(ctx, ciphertext.Bytes(), testKey, Metadata{Parameters: parameters, OriginalSize: n})
	if err != nil || !bytes.Equal(input, plain) {
		t.Fatalf("could not decrypt prepared stream: %v", err)
	}
	copied := *operation
	if _, err := copied.EncryptStream(ctx, io.Discard, bytes.NewReader(input)); err == nil {
		t.Fatal("prepared stream could be reused after copying")
	}
	if _, err := (&Encryption{}).EncryptStream(ctx, io.Discard, bytes.NewReader(input)); err == nil {
		t.Fatal("uninitialized prepared stream was accepted")
	}
	if _, err := service.PrepareEncryption(nil, testKey, cfg); err == nil {
		t.Fatal("nil context was accepted")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := service.PrepareEncryption(cancelled, testKey, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}
