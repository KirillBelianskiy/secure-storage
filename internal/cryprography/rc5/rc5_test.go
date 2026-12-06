package rc5

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"testing"
)

func TestNewCipherInvalidParameters(t *testing.T) {
	for _, tt := range []struct {
		name    string
		w, r, b int
		key     []byte
	}{
		{"negative word size", -16, 12, 0, nil},
		{"unsupported word size", 24, 12, 0, nil},
		{"negative rounds", 32, -1, 0, nil},
		{"too many rounds", 32, 256, 0, nil},
		{"negative key size", 32, 12, -1, nil},
		{"too large key size", 32, 12, 256, make([]byte, 256)},
		{"key too short", 32, 12, 2, []byte{1}},
		{"key too long", 32, 12, 0, []byte{1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if c, err := NewCipher(tt.w, tt.r, tt.b, tt.key); c != nil || err == nil {
				t.Fatalf("NewCipher() = (%v, %v), want (nil, error)", c, err)
			}
		})
	}
}

func TestKnownAnswers(t *testing.T) {
	for _, tt := range []struct {
		w, rounds                  int
		key, plaintext, ciphertext string
	}{
		// Ривест, приложение §9. Каждое 32-битное слово записано в Little Endian.
		// https://people.csail.mit.edu/rivest/pubs/Riv94.pdf
		{32, 12, "00000000000000000000000000000000", "0000000000000000", "21a5dbee154b8f6d"},
		{32, 12, "915f4619be41b2516355a50110a9ce91", "21a5dbee154b8f6d", "f7c013ac5b2b8952"},

		// Krovetz, Internet-Draft §4.
		// https://datatracker.ietf.org/doc/html/draft-krovetz-rc6-rc5-vectors-00#section-4
		{16, 16, "0001020304050607", "00010203", "23a8d72e"},
		{64, 24, "000102030405060708090a0b0c0d0e0f1011121314151617",
			"000102030405060708090a0b0c0d0e0f", "a46772820edbce0235abea32ae7178da"},

		// RFC 2040 §9.3. Первый блок CBC при нулевом IV совпадает с RC5(P).
		// https://www.rfc-editor.org/rfc/rfc2040.html#section-9.3
		{32, 0, "00", "0000000000000000", "7a7bba4d79111d1e"},
		{32, 12, "0102030405", "ffffffffffffffff", "97e0787837ed317f"},
		// Пустой ключ и ключ 00 дают одинаковый начальный массив L = [0].
		{32, 0, "", "0000000000000000", "7a7bba4d79111d1e"},
	} {
		key := decodeHex(t, tt.key)
		name := fmt.Sprintf("%d/%d/%d/key=%s", tt.w, tt.rounds, len(key), tt.key)
		t.Run(name, func(t *testing.T) {
			c := newTestCipher(t, tt.w, tt.rounds, key)
			plain := decodeHex(t, tt.plaintext)
			encrypted := decodeHex(t, tt.ciphertext)
			dst := make([]byte, c.BlockSize())

			c.Encrypt(dst, plain)
			if !bytes.Equal(dst, encrypted) {
				t.Errorf("Encrypt() = %x, want %x", dst, encrypted)
			}
			c.Decrypt(dst, encrypted)
			if !bytes.Equal(dst, plain) {
				t.Errorf("Decrypt() = %x, want %x", dst, plain)
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	for _, w := range []int{16, 32, 64} {
		for _, rounds := range []int{0, 1, 12, 255} {
			wordBytes := w / 8
			for _, keySize := range []int{0, 1, wordBytes, wordBytes + 1, 16, 255} {
				t.Run(fmt.Sprintf("%d/%d/%d", w, rounds, keySize), func(t *testing.T) {
					key := make([]byte, keySize)
					for i := range key {
						key[i] = byte(i + 1)
					}
					c := newTestCipher(t, w, rounds, key)
					if got, want := c.BlockSize(), 2*wordBytes; got != want {
						t.Fatalf("BlockSize() = %d, want %d", got, want)
					}
					if got, want := len(c.subkeys), 2*(rounds+1); got != want {
						t.Fatalf("len(subkeys) = %d, want %d", got, want)
					}

					plain := make([]byte, c.BlockSize())
					for i := range plain {
						plain[i] = byte(3 + 29*i)
					}
					encrypted := make([]byte, len(plain))
					c.Encrypt(encrypted, plain)

					got := bytes.Clone(plain)
					c.Encrypt(got, got)
					if !bytes.Equal(got, encrypted) {
						t.Errorf("in-place Encrypt() = %x, want %x", got, encrypted)
					}
					c.Decrypt(got, got)
					if !bytes.Equal(got, plain) {
						t.Errorf("in-place Decrypt() = %x, want %x", got, plain)
					}
				})
			}
		}
	}
}

func TestWordOperations(t *testing.T) {
	for _, tt := range []struct {
		w            int
		mask, value  uint64
		littleEndian string
	}{
		{16, math.MaxUint16, 0x0201, "0102"},
		{32, math.MaxUint32, 0x04030201, "01020304"},
		{64, math.MaxUint64, 0x0807060504030201, "0102030405060708"},
	} {
		t.Run(fmt.Sprint(tt.w), func(t *testing.T) {
			c := newTestCipher(t, tt.w, 0, nil)
			if c.mask != tt.mask {
				t.Errorf("mask = %#x, want %#x", c.mask, tt.mask)
			}
			if got := c.add(tt.mask, 2); got != 1 {
				t.Errorf("add(mask, 2) = %#x, want 1", got)
			}
			if got := c.sub(0, 1); got != tt.mask {
				t.Errorf("sub(0, 1) = %#x, want %#x", got, tt.mask)
			}

			word := decodeHex(t, tt.littleEndian)
			if got := c.readWord(append(bytes.Clone(word), 0xaa)); got != tt.value {
				t.Errorf("readWord() = %#x, want %#x", got, tt.value)
			}
			dst := bytes.Repeat([]byte{0xaa}, len(word)+1)
			c.writeWord(dst, tt.value|^tt.mask)
			if expected := append(bytes.Clone(word), 0xaa); !bytes.Equal(dst, expected) {
				t.Errorf("writeWord() = %x, want %x", dst, expected)
			}
		})
	}
}

func TestRotations(t *testing.T) {
	for _, w := range []int{16, 32, 64} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			c := newTestCipher(t, w, 0, nil)
			highBit := uint64(1) << (w - 1)
			word := highBit | 1
			for _, tt := range []struct {
				shift       uint64
				left, right uint64
			}{
				{0, word, word},
				{1, 3, highBit | highBit>>1},
				{uint64(w - 1), highBit | highBit>>1, 3},
				{uint64(w), word, word},
				{uint64(w + 1), 3, highBit | highBit>>1},
				{math.MaxUint64, highBit | highBit>>1, 3},
			} {
				if got := c.rotateLeft(word|^c.mask, tt.shift); got != tt.left {
					t.Errorf("rotateLeft(shift=%d) = %#x, want %#x", tt.shift, got, tt.left)
				}
				if got := c.rotateRight(word|^c.mask, tt.shift); got != tt.right {
					t.Errorf("rotateRight(shift=%d) = %#x, want %#x", tt.shift, got, tt.right)
				}
			}
		})
	}
}

func TestBlockBuffers(t *testing.T) {
	for _, w := range []int{16, 32, 64} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			c := newTestCipher(t, w, 12, []byte{1, 2, 3})
			size := c.BlockSize()
			plain := bytes.Repeat([]byte{0x17}, size)
			encrypted := make([]byte, size)
			c.Encrypt(encrypted, plain)

			for _, op := range []struct {
				name        string
				run         func(dst, src []byte)
				input, want []byte
			}{
				{"Encrypt", c.Encrypt, plain, encrypted},
				{"Decrypt", c.Decrypt, encrypted, plain},
			} {
				t.Run(op.name, func(t *testing.T) {
					src := append(bytes.Clone(op.input), 0xaa)
					original := bytes.Clone(src)
					dst := bytes.Repeat([]byte{0xbb}, size+2)
					op.run(dst, src)
					if !bytes.Equal(src, original) {
						t.Errorf("source changed: %x, want %x", src, original)
					}
					if expected := append(bytes.Clone(op.want), 0xbb, 0xbb); !bytes.Equal(dst, expected) {
						t.Errorf("destination = %x, want %x", dst, expected)
					}

					// Совпадают адреса начала, длины срезов различаются.
					op.run(src[:size], src)
					if expected := append(bytes.Clone(op.want), 0xaa); !bytes.Equal(src, expected) {
						t.Errorf("in-place result = %x, want %x", src, expected)
					}

					// Совпадают хвосты срезов, первые блоки только соприкасаются.
					shared := make([]byte, 2*size+1)
					copy(shared, op.input)
					shared[2*size] = 0xcc
					op.run(shared[size:], shared)
					if expected := append(bytes.Clone(op.want), 0xcc); !bytes.Equal(shared[size:], expected) {
						t.Errorf("adjacent block result = %x, want %x", shared[size:], expected)
					}

					for _, tt := range []struct {
						name     string
						dst, src []byte
					}{
						{"short source", dst, src[:size-1]},
						{"short destination", dst[:size-1], src},
						{"nil source", dst, nil},
						{"nil destination", nil, src},
						{"destination starts inside source", shared[1:], shared[:size]},
						{"source starts inside destination", shared[:size], shared[1:]},
						{"one byte overlap", shared[size-1:], shared[:size]},
					} {
						t.Run(tt.name, func(t *testing.T) {
							before := bytes.Clone(tt.dst)
							requirePanic(t, func() { op.run(tt.dst, tt.src) })
							if !bytes.Equal(tt.dst, before) {
								t.Error("destination changed before panic")
							}
						})
					}
				})
			}
		})
	}
}

func TestConcurrentUseKeepsSubkeys(t *testing.T) {
	key := []byte{1, 2, 3}
	c := newTestCipher(t, 64, 24, key)
	before := slices.Clone(c.subkeys)
	clear(key)
	plain := bytes.Repeat([]byte{0x42}, c.BlockSize())
	wantCipher := make([]byte, len(plain))
	reference := newTestCipher(t, 64, 24, []byte{1, 2, 3})
	reference.Encrypt(wantCipher, plain)

	t.Cleanup(func() {
		if !slices.Equal(c.subkeys, before) {
			t.Error("Encrypt or Decrypt modified the expanded key")
		}
	})
	for worker := range 8 {
		t.Run(fmt.Sprint(worker), func(t *testing.T) {
			t.Parallel()
			buf := make([]byte, len(plain))
			c.Encrypt(buf, plain)
			if !bytes.Equal(buf, wantCipher) {
				t.Errorf("Encrypt() = %x, want %x", buf, wantCipher)
			}
			c.Decrypt(buf, buf)
			if !bytes.Equal(buf, plain) {
				t.Errorf("Decrypt() = %x, want %x", buf, plain)
			}
		})
	}
}

func TestBlockOperationsDoNotAllocate(t *testing.T) {
	for _, w := range []int{16, 32, 64} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			c := newTestCipher(t, w, 12, nil)
			src, dst := make([]byte, c.BlockSize()), make([]byte, c.BlockSize())
			allocs := testing.AllocsPerRun(100, func() {
				c.Encrypt(dst, src)
				c.Decrypt(src, dst)
			})
			if allocs != 0 {
				t.Errorf("Encrypt + Decrypt allocate %g times, want 0", allocs)
			}
		})
	}
}

func newTestCipher(t *testing.T, w, rounds int, key []byte) *RC5 {
	t.Helper()
	c, err := NewCipher(w, rounds, len(key), key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func requirePanic(t *testing.T, run func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Error("expected panic")
		}
	}()
	run()
}
