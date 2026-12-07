package rc5

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

type RC5 struct {
	w, r, b int
	mask    uint64
	subkeys []uint64
}

var _ cipher.Block = (*RC5)(nil)

func NewCipher(w, r, b int, key []byte) (*RC5, error) {
	if w != 16 && w != 32 && w != 64 {
		return nil, fmt.Errorf("rc5: invalid word size %d (want 16, 32, or 64)", w)
	}
	if r < 0 || r > 255 {
		return nil, fmt.Errorf("rc5: invalid round count %d (want 0 to 255)", r)
	}
	if b < 0 || b > 255 {
		return nil, fmt.Errorf("rc5: invalid key size %d (want 0 to 255 bytes)", b)
	}
	if len(key) != b {
		return nil, fmt.Errorf("rc5: key has %d bytes, want %d", len(key), b)
	}

	c := &RC5{
		w:       w,
		r:       r,
		b:       b,
		mask:    ^uint64(0) >> (64 - w),
		subkeys: make([]uint64, 2*(r+1)),
	}
	c.expandKey(key)
	return c, nil
}

func (c *RC5) expandKey(key []byte) {
	wordBytes := c.w / 8
	keyWords := make([]uint64, max(1, (c.b+wordBytes-1)/wordBytes))
	for i, value := range key {
		keyWords[i/wordBytes] |= uint64(value) << (8 * (i % wordBytes))
	}

	var p, q uint64
	switch c.w {
	case 16:
		p, q = 0xB7E1, 0x9E37
	case 32:
		p, q = 0xB7E15163, 0x9E3779B9
	case 64:
		p, q = 0xB7E151628AED2A6B, 0x9E3779B97F4A7C15
	}

	// S[i] = (Pw + i*Qw) mod 2^w.
	s := c.subkeys
	s[0] = p
	for i := 1; i < len(s); i++ {
		s[i] = c.add(s[i-1], q)
	}

	var a, b uint64
	i, j := 0, 0
	for range 3 * max(len(s), len(keyWords)) {
		// A = S[i] = ROTL(S[i] + A + B, 3).
		// B = L[j] = ROTL(L[j] + A + B, A + B), where A has already been updated.
		a = c.rotateLeft(c.add(s[i], c.add(a, b)), 3)
		s[i] = a
		sum := c.add(a, b)
		b = c.rotateLeft(c.add(keyWords[j], sum), sum)
		keyWords[j] = b

		i = (i + 1) % len(s)
		j = (j + 1) % len(keyWords)
	}
}

func (c *RC5) BlockSize() int {
	return 2 * c.w / 8
}

func (c *RC5) Encrypt(dst, src []byte) {
	c.checkBuffers(dst, src)

	wordBytes := c.w / 8
	a := c.add(c.readWord(src), c.subkeys[0])
	b := c.add(c.readWord(src[wordBytes:]), c.subkeys[1])

	for i := 1; i <= c.r; i++ {
		// A = ROTL(A XOR B, B) + S[2*i].
		// B = ROTL(B XOR A, A) + S[2*i+1], where A has already been updated.
		a = c.add(c.rotateLeft(a^b, b), c.subkeys[2*i])
		b = c.add(c.rotateLeft(b^a, a), c.subkeys[2*i+1])
	}

	c.writeWord(dst, a)
	c.writeWord(dst[wordBytes:], b)
}

func (c *RC5) Decrypt(dst, src []byte) {
	c.checkBuffers(dst, src)

	wordBytes := c.w / 8
	a := c.readWord(src)
	b := c.readWord(src[wordBytes:])

	for i := c.r; i >= 1; i-- {
		// B = ROTR(B - S[2*i+1], A) XOR A.
		// A = ROTR(A - S[2*i], B) XOR B, where A has already been recovered.
		b = c.rotateRight(c.sub(b, c.subkeys[2*i+1]), a) ^ a
		a = c.rotateRight(c.sub(a, c.subkeys[2*i]), b) ^ b
	}

	c.writeWord(dst, c.sub(a, c.subkeys[0]))
	c.writeWord(dst[wordBytes:], c.sub(b, c.subkeys[1]))
}

func (c *RC5) checkBuffers(dst, src []byte) {
	size := c.BlockSize()
	if len(src) < size {
		panic("rc5: input not full block")
	}
	if len(dst) < size {
		panic("rc5: output not full block")
	}
	if &dst[0] == &src[0] {
		return
	}

	for i := 1; i < size; i++ {
		if &dst[0] == &src[i] || &src[0] == &dst[i] {
			panic("rc5: invalid buffer overlap")
		}
	}
}

func (c *RC5) rotateLeft(x, n uint64) uint64 {
	x &= c.mask
	k := n % uint64(c.w)
	return ((x << k) | (x >> (uint64(c.w) - k))) & c.mask
}

func (c *RC5) rotateRight(x, n uint64) uint64 {
	x &= c.mask
	k := n % uint64(c.w)
	return ((x >> k) | (x << (uint64(c.w) - k))) & c.mask
}

func (c *RC5) readWord(src []byte) uint64 {
	switch c.w {
	case 16:
		return uint64(binary.LittleEndian.Uint16(src))
	case 32:
		return uint64(binary.LittleEndian.Uint32(src))
	default:
		return binary.LittleEndian.Uint64(src)
	}
}

func (c *RC5) writeWord(dst []byte, value uint64) {
	switch c.w {
	case 16:
		binary.LittleEndian.PutUint16(dst, uint16(value))
	case 32:
		binary.LittleEndian.PutUint32(dst, uint32(value))
	case 64:
		binary.LittleEndian.PutUint64(dst, value)
	}
}

func (c *RC5) add(a, b uint64) uint64 {
	return (a + b) & c.mask
}

func (c *RC5) sub(a, b uint64) uint64 {
	return (a - b) & c.mask
}
