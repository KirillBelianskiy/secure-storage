package filecipher

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
)

const (
	magic         = "SSFC"
	formatVersion = 1
	prefixSize    = len(magic) + 1 + 4
	fixedHeader   = 13
	maxBlockSize  = 16
	rc5ParamsSize = 3
	maxHeaderSize = fixedHeader + 2*maxBlockSize + rc5ParamsSize
	algorithmRC5  = 1
	algorithmMac  = 2
)

func writeHeader(dst io.Writer, meta symmetric.Metadata) error {
	if meta.OriginalSize < 0 || len(meta.IV) > maxBlockSize || len(meta.Delta) > maxBlockSize {
		return errors.New("invalid header field size")
	}
	var record [prefixSize + maxHeaderSize]byte
	copy(record[:], magic)
	record[len(magic)] = formatVersion
	body := record[prefixSize:]
	body[1], body[2] = byte(meta.Mode), byte(meta.Padding)
	binary.BigEndian.PutUint64(body[3:11], uint64(meta.OriginalSize))
	body[11], body[12] = byte(len(meta.IV)), byte(len(meta.Delta))
	end := fixedHeader + copy(body[fixedHeader:], meta.IV)
	end += copy(body[end:], meta.Delta)

	switch meta.Algorithm {
	case symmetric.RC5:
		params := meta.RC5
		if params == nil || params.W < 0 || params.W > 255 ||
			params.R < 0 || params.R > 255 || params.B < 0 || params.B > 255 {
			return errors.New("invalid RC5 header parameters")
		}
		body[0] = algorithmRC5
		body[end], body[end+1], body[end+2] = byte(params.W), byte(params.R), byte(params.B)
		end += rc5ParamsSize
	case symmetric.MacGuffin:
		if meta.RC5 != nil {
			return errors.New("unexpected RC5 header parameters")
		}
		body[0] = algorithmMac
	default:
		return errors.New("unsupported header algorithm")
	}
	binary.BigEndian.PutUint32(record[len(magic)+1:prefixSize], uint32(end))
	data := record[:prefixSize+end]
	n, err := dst.Write(data)
	if err != nil {
		return fmt.Errorf("write container header: %w", err)
	}
	if n != len(data) {
		return fmt.Errorf("write container header: %w", io.ErrShortWrite)
	}
	return nil
}

func readHeader(src io.Reader) (symmetric.Metadata, error) {
	var prefix [prefixSize]byte
	if _, err := io.ReadFull(src, prefix[:]); err != nil {
		return symmetric.Metadata{}, fmt.Errorf("read container prefix: %w", err)
	}
	if string(prefix[:len(magic)]) != magic {
		return symmetric.Metadata{}, errors.New("invalid container magic")
	}
	if prefix[len(magic)] != formatVersion {
		return symmetric.Metadata{}, fmt.Errorf("unsupported container version %d", prefix[len(magic)])
	}
	length := binary.BigEndian.Uint32(prefix[len(magic)+1:])
	if length < fixedHeader || length > maxHeaderSize {
		return symmetric.Metadata{}, errors.New("invalid container header length")
	}
	var payload [maxHeaderSize]byte
	body := payload[:length]
	if _, err := io.ReadFull(src, body); err != nil {
		return symmetric.Metadata{}, fmt.Errorf("read container header: %w", err)
	}

	size := binary.BigEndian.Uint64(body[3:11])
	ivLen, deltaLen := int(body[11]), int(body[12])
	if size > math.MaxInt64 || ivLen > maxBlockSize || deltaLen > maxBlockSize {
		return symmetric.Metadata{}, errors.New("invalid header field size")
	}
	var algorithm symmetric.AlgorithmConfig
	end := fixedHeader + ivLen + deltaLen
	switch body[0] {
	case algorithmRC5:
		if end+rc5ParamsSize != len(body) {
			return symmetric.Metadata{}, errors.New("invalid RC5 header length")
		}
		algorithm.Algorithm = symmetric.RC5
		algorithm.RC5 = &symmetric.RC5Params{W: int(body[end]), R: int(body[end+1]), B: int(body[end+2])}
	case algorithmMac:
		if end != len(body) {
			return symmetric.Metadata{}, errors.New("invalid MacGuffin header length")
		}
		algorithm.Algorithm = symmetric.MacGuffin
	default:
		return symmetric.Metadata{}, errors.New("unsupported header algorithm")
	}
	return symmetric.Metadata{
		AlgorithmConfig: algorithm,
		Mode:            symmetric.Mode(body[1]),
		Padding:         symmetric.Padding(body[2]),
		Delta:           body[fixedHeader+ivLen : end : end],
		IV:              body[fixedHeader : fixedHeader+ivLen : fixedHeader+ivLen],
		OriginalSize:    int64(size),
	}, nil
}
