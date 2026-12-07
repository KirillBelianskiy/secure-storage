package macguffin

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

const (
	BlockSize = 8
	KeySize   = 16
	WordSize  = 16
	Rounds    = 32
	SBoxCount = 8
)

type MacGuffin struct {
	subkeys [Rounds][3]uint16
}

var _ cipher.Block = (*MacGuffin)(nil)

func NewCipher(key []byte) (*MacGuffin, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf(
			"macguffin: invalid key size %d, expected %d",
			len(key), KeySize,
		)
	}

	var macguffin MacGuffin
	macguffin.expandKey(key)

	return &macguffin, nil
}

func (cipher *MacGuffin) BlockSize() int {
	return BlockSize
}

func (cipher *MacGuffin) Encrypt(dst, src []byte) {
	cipher.checkBuffers(dst, src)
	block := readBlock(src)
	writeBlock(dst, cipher.encryptWords(block))
}

func (cipher *MacGuffin) Decrypt(dst, src []byte) {
	cipher.checkBuffers(dst, src)
	block := readBlock(src)
	writeBlock(dst, cipher.decryptWords(block))
}

func readBlock(src []byte) [4]uint16 {
	var block [4]uint16
	for i := range block {
		block[i] = binary.LittleEndian.Uint16(src[2*i:])
	}
	return block
}

func writeBlock(dst []byte, block [4]uint16) {
	for i, word := range block {
		binary.LittleEndian.PutUint16(dst[2*i:], word)
	}
}

func (cipher *MacGuffin) checkBuffers(dst, src []byte) {
	size := cipher.BlockSize()
	if len(src) < size {
		panic("macguffin: input not full block")
	}
	if len(dst) < size {
		panic("macguffin: output not full block")
	}
	if &dst[0] == &src[0] {
		return
	}

	for i := 1; i < size; i++ {
		if &dst[0] == &src[i] || &src[0] == &dst[i] {
			panic("macguffin: invalid buffer overlap")
		}
	}
}
