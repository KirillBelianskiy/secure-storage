package modes

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type vector struct {
	name string
	mode Mode
	want string
}

// Standard modes use NIST SP 800-38A Appendix F AES-128 vectors.
// PCBC and Random Delta use independently computed AES-ECB primitive outputs.
var vectors = []vector{
	{"ECB", ECB, "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4"},
	{"CBC", CBC, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"},
	{"PCBC", PCBC, "7649abac8119b246cee98e9b12e9197d9e8baff12ad5270a0d1eef93d70379945700b39803779fa35a3c600a49a163c033ae199f27379f21be6dd57d295cc87d"},
	{"CFB", CFB, "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6"},
	{"OFB", OFB, "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed8259740051e9c5fecf64344f7a82260edcc304c6528f659c77866a510d9c1d6ae5e"},
	{"CTR", CTR, "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee"},
	{"RandomDelta", RandomDelta, "3b3fd92eb72dad20333449f8e83cfb4a43d8b8d739ffa1dbf0657d05fa6bd959ec98325b58da2cac2d6e77a5e683b6ad9b20ae43747d7e1445a895ba43f4ed17"},
}

func fromHex(t testing.TB, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func newAES(t testing.TB) cipher.Block {
	t.Helper()
	block, err := aes.NewCipher(fromHex(t, "2b7e151628aed2a6abf7158809cf4f3c"))
	if err != nil {
		t.Fatal(err)
	}
	return block
}

func testParams(t testing.TB, mode Mode) (iv, delta []byte) {
	t.Helper()
	if mode == ECB {
		return nil, nil
	}
	iv = fromHex(t, "000102030405060708090a0b0c0d0e0f")
	if mode == CTR {
		iv = fromHex(t, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
	}
	if mode == RandomDelta {
		delta = fromHex(t, "000000000000000000000000000001ff")
	}
	return iv, delta
}

func testProcessor(t testing.TB, mode Mode, workers int) *BlockModeProcessor {
	t.Helper()
	iv, delta := testParams(t, mode)
	p, err := NewProcessorWithOptions(newAES(t), mode, iv, delta, Options{Workers: workers, ConcurrentBlock: true})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func transform(t testing.TB, p *BlockModeProcessor, input []byte, decrypt bool) []byte {
	t.Helper()
	output, err := p.Transform(input, decrypt)
	if err != nil {
		t.Fatal(err)
	}
	return output
}

func TestVectors(t *testing.T) {
	plain := fromHex(t, "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			want := fromHex(t, v.want)
			for _, size := range []int{0, aes.BlockSize, len(plain)} {
				if got := transform(t, testProcessor(t, v.mode, 1), plain[:size], false); !bytes.Equal(got, want[:size]) {
					t.Fatalf("encrypt got %x, want %x", got, want[:size])
				}
				if got := transform(t, testProcessor(t, v.mode, 1), want[:size], true); !bytes.Equal(got, plain[:size]) {
					t.Fatalf("decrypt got %x, want %x", got, plain[:size])
				}
			}
		})
	}
}

func TestParallelAndChunked(t *testing.T) {
	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			data := make([]byte, 4096*aes.BlockSize)
			for i := range data {
				data[i] = byte(i ^ (i >> 8))
			}
			chunks := []int{16, 512 * 16, 16}
			if !v.mode.RequiresFullBlocks() {
				data = data[:len(data)-3]
				chunks = []int{1, 3, 8194, 7, 16}
			}
			original := bytes.Clone(data)
			encrypted := transform(t, testProcessor(t, v.mode, 1), data, false)
			if !bytes.Equal(data, original) {
				t.Fatal("input changed during encryption")
			}
			for _, decrypt := range []bool{false, true} {
				src, want := data, encrypted
				if decrypt {
					src, want = encrypted, data
				}
				source := bytes.Clone(src)
				if got := transform(t, testProcessor(t, v.mode, 3), src, decrypt); !bytes.Equal(got, want) {
					t.Fatalf("parallel result differs, decrypt=%v", decrypt)
				}
				p := testProcessor(t, v.mode, 3)
				out := make([]byte, 0, len(data))
				offset := 0
				for _, n := range chunks {
					out = append(out, transform(t, p, src[offset:offset+n], decrypt)...)
					offset += n
				}
				out = append(out, transform(t, p, src[offset:], decrypt)...)
				if !bytes.Equal(out, want) || !bytes.Equal(src, source) {
					t.Fatalf("chunked result or input differs, decrypt=%v", decrypt)
				}
			}
		})
	}
}

func TestStandardLibrary(t *testing.T) {
	block := newAES(t)
	plaintext := bytes.Repeat([]byte("block for test!!"), 513)
	for _, mode := range []Mode{CBC, CFB, OFB, CTR} {
		t.Run(vectors[mode].name, func(t *testing.T) {
			iv, _ := testParams(t, mode)
			src := plaintext
			expected := make([]byte, len(src))
			if mode != CBC {
				src = src[:len(src)-7]
				expected = expected[:len(src)]
			}
			switch mode {
			case CBC:
				cipher.NewCBCEncrypter(block, iv).CryptBlocks(expected, src)
			case CFB:
				cipher.NewCFBEncrypter(block, iv).XORKeyStream(expected, src)
			case OFB:
				cipher.NewOFB(block, iv).XORKeyStream(expected, src)
			case CTR:
				cipher.NewCTR(block, iv).XORKeyStream(expected, src)
			}
			got := transform(t, testProcessor(t, mode, 4), src, false)
			if !bytes.Equal(got, expected) {
				t.Fatal("differs from standard library")
			}
		})
	}
}

type identityBlock int

func (b identityBlock) BlockSize() int          { return int(b) }
func (b identityBlock) Encrypt(dst, src []byte) { copy(dst[:b], src[:b]) }
func (b identityBlock) Decrypt(dst, src []byte) { b.Encrypt(dst, src) }

func TestInvalidParameters(t *testing.T) {
	block := newAES(t)
	validIV := make([]byte, aes.BlockSize)
	for _, tc := range []struct {
		name  string
		block cipher.Block
		mode  Mode
		iv    []byte
		delta []byte
		opts  Options
	}{
		{name: "nil cipher", mode: ECB},
		{name: "zero block size", block: identityBlock(0), mode: ECB},
		{name: "invalid mode", block: block, mode: 255},
		{name: "ECB with IV", block: block, mode: ECB, iv: validIV},
		{name: "ECB with delta", block: block, mode: ECB, delta: []byte{1}},
		{name: "CBC without IV", block: block, mode: CBC},
		{name: "PCBC without IV", block: block, mode: PCBC},
		{name: "CFB without IV", block: block, mode: CFB},
		{name: "OFB without IV", block: block, mode: OFB},
		{name: "CTR wrong IV", block: block, mode: CTR, iv: []byte{1}},
		{name: "Random Delta without IV", block: block, mode: RandomDelta},
		{name: "Random Delta wrong size", block: block, mode: RandomDelta, iv: validIV, delta: []byte{1}},
		{name: "Random Delta zero step", block: block, mode: RandomDelta, iv: validIV, delta: validIV},
		{name: "negative workers", block: block, mode: ECB, opts: Options{Workers: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewProcessorWithOptions(tc.block, tc.mode, tc.iv, tc.delta, tc.opts); err == nil {
				t.Fatal("accepted invalid parameters")
			}
		})
	}

	for _, mode := range []Mode{ECB, CBC, PCBC} {
		p := testProcessor(t, mode, 1)
		if _, err := p.Transform([]byte{1}, false); err == nil {
			t.Fatal("accepted a partial block")
		}
		transform(t, p, validIV, true)
		if _, err := p.Transform(validIV, false); err == nil {
			t.Fatal("accepted direction change")
		}
	}
	var zero BlockModeProcessor
	if _, err := zero.Transform(nil, false); err == nil {
		t.Fatal("accepted uninitialized processor")
	}
	if _, err := testProcessor(t, CTR, 1).TransformContext(nil, nil, false); err == nil {
		t.Fatal("accepted nil context")
	}
}

func TestCounterExhaustion(t *testing.T) {
	for _, tc := range []struct {
		mode             Mode
		iv, delta, first []byte
	}{
		{CTR, []byte{255, 254}, nil, []byte{255, 254}},
		{RandomDelta, []byte{254, 0}, []byte{1, 255}, []byte{254, 0}},
	} {
		t.Run(vectors[tc.mode].name, func(t *testing.T) {
			p, err := NewProcessor(identityBlock(2), tc.mode, tc.iv, tc.delta)
			if err != nil {
				t.Fatal(err)
			}
			clear(tc.iv)
			clear(tc.delta)
			if _, err := p.Transform(make([]byte, 5), false); !errors.Is(err, ErrCounterExhausted) {
				t.Fatalf("got %v", err)
			}
			if got := transform(t, p, make([]byte, 3), false); !bytes.Equal(got, append(tc.first, 255)) {
				t.Fatalf("unexpected counter bytes %x", got)
			}
			if got := transform(t, p, []byte{0}, false); !bytes.Equal(got, []byte{255}) {
				t.Fatalf("unexpected cached byte %x", got)
			}
			if _, err := p.Transform([]byte{0}, false); !errors.Is(err, ErrCounterExhausted) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

type gatedBlock struct {
	identityBlock
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *gatedBlock) Encrypt(dst, src []byte) {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	b.identityBlock.Encrypt(dst, src)
}

func TestCancellationLeavesStateUnchanged(t *testing.T) {
	block := &gatedBlock{identityBlock: 4, entered: make(chan struct{}), release: make(chan struct{})}
	p, err := NewProcessorWithOptions(block, CTR, []byte{0, 0, 0, 9}, nil, Options{Workers: 4, ConcurrentBlock: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := p.TransformContext(ctx, make([]byte, 4096), false)
		done <- err
	}()
	select {
	case <-block.entered:
	case <-time.After(3 * time.Second):
		cancel()
		close(block.release)
		t.Fatal("workers did not start")
	}
	_, overlapErr := p.Transform([]byte{1}, false)
	cancel()
	close(block.release)
	if overlapErr == nil {
		t.Error("overlapping call succeeded")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("workers did not stop")
	}
	if _, err := p.TransformContext(ctx, nil, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if got := transform(t, p, make([]byte, 4), false); !bytes.Equal(got, []byte{0, 0, 0, 9}) {
		t.Fatalf("counter moved after cancellation: %v", got)
	}
}

func BenchmarkModes(b *testing.B) {
	for _, v := range vectors {
		switch v.mode {
		case ECB, CBC, CFB, CTR, RandomDelta:
		default:
			continue
		}
		decrypt := v.mode == CBC || v.mode == CFB
		for _, size := range []int{4 << 10, 64 << 10, 1 << 20} {
			for _, workers := range []int{1, 4} {
				b.Run(fmt.Sprintf("%s/%dKiB/w%d", v.name, size>>10, workers), func(b *testing.B) {
					data := make([]byte, size)
					block := newAES(b)
					iv, delta := testParams(b, v.mode)
					b.SetBytes(int64(size))
					b.ReportAllocs()
					b.ResetTimer()
					for range b.N {
						p, err := NewProcessorWithOptions(block, v.mode, iv, delta, Options{Workers: workers, ConcurrentBlock: true})
						if err != nil {
							b.Fatal(err)
						}
						transform(b, p, data, decrypt)
					}
				})
			}
		}
	}
}
