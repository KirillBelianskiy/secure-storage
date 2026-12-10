// Package symmetric combines the coursework block ciphers, modes and padding.
package symmetric

import (
	"crypto/cipher"
	"errors"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/macguffin"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/rc5"
)

type Algorithm string

const (
	RC5       Algorithm = "rc5"
	MacGuffin Algorithm = "macguffin"
)

type RC5Params struct {
	W int `json:"w"`
	R int `json:"r"`
	B int `json:"b"`
}

type AlgorithmConfig struct {
	Algorithm Algorithm  `json:"algorithm"`
	RC5       *RC5Params `json:"rc5,omitempty"`
}

type Config struct {
	AlgorithmConfig
	Mode    modes.Mode
	Padding padding.Mode
	Delta   []byte
}

const MetadataVersion = 1

type Metadata struct {
	Version int `json:"version"`
	AlgorithmConfig
	Mode         modes.Mode   `json:"mode"`
	Padding      padding.Mode `json:"padding"`
	IV           []byte       `json:"iv,omitempty"`
	Delta        []byte       `json:"delta,omitempty"`
	OriginalSize int64        `json:"original_size"`
}

func (c AlgorithmConfig) newBlock(key []byte) (cipher.Block, error) {
	switch c.Algorithm {
	case RC5:
		if c.RC5 == nil {
			return nil, errors.New("RC5 parameters are required")
		}
		return rc5.NewCipher(c.RC5.W, c.RC5.R, c.RC5.B, key)
	case MacGuffin:
		if c.RC5 != nil {
			return nil, errors.New("RC5 parameters are only used with RC5")
		}
		return macguffin.NewCipher(key)
	default:
		return nil, errors.New("unknown cipher algorithm")
	}
}

func validateModes(mode modes.Mode, pad padding.Mode) error {
	if mode > modes.RandomDelta {
		return errors.New("unknown cipher mode")
	}
	if pad > padding.ISO10126 {
		return errors.New("unknown padding mode")
	}
	return nil
}
