package macguffin

import (
	"bytes"
	"encoding/hex"
	"math/rand/v2"
	"testing"
)

const (
	sequentialKey   = "000102030405060708090a0b0c0d0e0f"
	sequentialPlain = "1011121314151617"
	sequentialCrypt = "167f901b3d4c310c"
)

// Эталоны получены вызовами mcg_keyset, mcg_block_encrypt и mcg_block_decrypt
// из приложения статьи Blaze и Schneier, «Optimized C Language Implementation».
// https://www.schneier.com/wp-content/uploads/2016/02/paper-macguffin.pdf#page=8
func TestKnownAnswers(t *testing.T) {
	for _, tt := range []struct {
		name, key, plain, encrypted string
	}{
		{"zeros", "00000000000000000000000000000000", "0000000000000000", "a560ae037fdc2db4"},
		{"ones", "ffffffffffffffffffffffffffffffff", "ffffffffffffffff", "438718f43a614b82"},
		{"sequential bytes", sequentialKey, sequentialPlain, sequentialCrypt},
		{"mixed bytes", "a11edb904372c55f0813f6da41a27782", "972011afc9612de3", "14075b7e6e3684c4"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestCipher(t, decodeHex(t, tt.key))
			plain := decodeHex(t, tt.plain)
			encrypted := decodeHex(t, tt.encrypted)

			if got := c.BlockSize(); got != 8 {
				t.Fatalf("BlockSize() = %d, want 8 bytes", got)
			}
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

func TestRoundFunction(t *testing.T) {
	// Эталоны получены из четырёх маскированных обращений к stable
	// в первом раунде mcg_block_encrypt из того же C-приложения.
	for _, tt := range []struct {
		name    string
		a, b, c uint16
		key     [3]uint16
		want    uint16
	}{
		{"zeros", 0, 0, 0, [3]uint16{}, 0xc86e},
		{"ones", 0xffff, 0xffff, 0xffff, [3]uint16{}, 0xedaf},
		{"selected bits", 0x0024, 0x0040, 0x2000, [3]uint16{}, 0xc86c},
		{"key mixing", 0x1234, 0xabcd, 0xfedc, [3]uint16{0x0f0f, 0x55aa, 0x1234}, 0x17cc},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := roundFunction(tt.a, tt.b, tt.c, tt.key); got != tt.want {
				t.Errorf("roundFunction() = %04x, want %04x", got, tt.want)
			}
		})
	}
}

func TestExpandKey(t *testing.T) {
	// Контрольные точки сняты в mcg_keyset из авторского C-приложения.
	// Первые две точки — блок левой половины сразу после mcg_block_encrypt.
	var partial MacGuffin
	block := [4]uint16{0x0100, 0x0302, 0x0504, 0x0706}
	for i, want := range [][4]uint16{
		{0x7fe0, 0x2629, 0x169f, 0x4ca0},
		{0xae83, 0xf6e5, 0x06d9, 0xe7c0},
	} {
		block = partial.encryptWords(block)
		if block != want {
			t.Fatalf("left half: iteration %d = %04x, want %04x", i, block, want)
		}
		partial.subkeys[i] = [3]uint16{block[0], block[1], block[2]}
	}

	// Тройки ek->val после XOR с правой половиной на указанных итерациях.
	c := newTestCipher(t, decodeHex(t, sequentialKey))
	for _, tt := range []struct {
		round int
		want  [3]uint16
	}{
		{0, [3]uint16{0x1fa0, 0xd81e, 0x190e}},
		{1, [3]uint16{0x1d0e, 0x9c6c, 0xd050}},
		{15, [3]uint16{0xa588, 0xce60, 0x2ccb}},
		{31, [3]uint16{0xb245, 0x6aeb, 0xe618}},
	} {
		if got := c.subkeys[tt.round]; got != tt.want {
			t.Errorf("subkeys[%d] = %04x, want %04x", tt.round, got, tt.want)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for i := range 64 {
		var key [KeySize]byte
		var plain, encrypted, decrypted [BlockSize]byte
		for j := range key {
			key[j] = byte(random.Uint32())
		}
		for j := range plain {
			plain[j] = byte(random.Uint32())
		}
		c := newTestCipher(t, key[:])
		c.Encrypt(encrypted[:], plain[:])
		c.Decrypt(decrypted[:], encrypted[:])
		if decrypted != plain {
			t.Fatalf("round-trip %d with key %x = %x, want %x", i, key, decrypted, plain)
		}
	}
}

func TestNewCipherInvalidKeySize(t *testing.T) {
	for _, tt := range []struct {
		name string
		key  []byte
	}{
		{"nil", nil},
		{"one byte short", make([]byte, KeySize-1)},
		{"one byte long", make([]byte, KeySize+1)},
		{"two keys", make([]byte, 2*KeySize)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if c, err := NewCipher(tt.key); c != nil || err == nil {
				t.Errorf("NewCipher() = (%v, %v), want (nil, error)", c, err)
			}
		})
	}
}

func TestBlockBuffers(t *testing.T) {
	c := newTestCipher(t, decodeHex(t, sequentialKey))
	plain := decodeHex(t, sequentialPlain)
	encrypted := decodeHex(t, sequentialCrypt)

	for _, op := range []struct {
		name        string
		run         func(dst, src []byte)
		input, want []byte
	}{
		{"Encrypt", c.Encrypt, plain, encrypted},
		{"Decrypt", c.Decrypt, encrypted, plain},
	} {
		t.Run(op.name, func(t *testing.T) {
			size := c.BlockSize()
			src := append(bytes.Clone(op.input), bytes.Repeat([]byte{0xaa}, size)...)
			original := bytes.Clone(src)
			tail := bytes.Repeat([]byte{0xbb}, size)
			dst := bytes.Repeat([]byte{0xbb}, 2*size)

			op.run(dst, src)
			if !bytes.Equal(src, original) {
				t.Errorf("source changed: %x, want %x", src, original)
			}
			if expected := append(bytes.Clone(op.want), tail...); !bytes.Equal(dst, expected) {
				t.Errorf("destination = %x, want %x", dst, expected)
			}

			for _, sameLength := range []bool{true, false} {
				inPlace := bytes.Clone(original)
				target := inPlace
				if !sameLength {
					target = inPlace[:size]
				}
				op.run(target, inPlace)
				if expected := append(bytes.Clone(op.want), original[size:]...); !bytes.Equal(inPlace, expected) {
					t.Errorf("in-place with sameLength=%t: %x, want %x", sameLength, inPlace, expected)
				}
			}

			// Первые блоки соседние, хотя полные срезы пересекаются.
			shared := bytes.Clone(src)
			op.run(shared[size:], shared)
			wantShared := append(bytes.Clone(op.input), op.want...)
			if !bytes.Equal(shared, wantShared) {
				t.Errorf("adjacent blocks = %x, want %x", shared, wantShared)
			}

			for _, tt := range []struct {
				name     string
				dst, src []byte
				panicMsg string
			}{
				{"short source", dst, src[:size-1], "macguffin: input not full block"},
				{"short destination", dst[:size-1], src, "macguffin: output not full block"},
				{"nil source", dst, nil, "macguffin: input not full block"},
				{"nil destination", nil, src, "macguffin: output not full block"},
				{"destination starts inside source", shared[1:], shared[:size], "macguffin: invalid buffer overlap"},
				{"source starts inside destination", shared[:size], shared[1:], "macguffin: invalid buffer overlap"},
				{"one byte overlap", shared[size-1:], shared[:size], "macguffin: invalid buffer overlap"},
			} {
				t.Run(tt.name, func(t *testing.T) {
					beforeDst, beforeSrc := bytes.Clone(tt.dst), bytes.Clone(tt.src)
					defer func() {
						if got := recover(); got != tt.panicMsg {
							t.Errorf("panic = %v, want %q", got, tt.panicMsg)
						}
						if !bytes.Equal(tt.dst, beforeDst) || !bytes.Equal(tt.src, beforeSrc) {
							t.Error("buffers changed before panic")
						}
					}()
					op.run(tt.dst, tt.src)
				})
			}
		})
	}
}

func newTestCipher(t *testing.T, key []byte) *MacGuffin {
	t.Helper()
	c, err := NewCipher(key)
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
