package filecipher

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
)

func rc5Header() symmetric.Metadata {
	return symmetric.Metadata{
		Parameters: symmetric.Parameters{
			Config: symmetric.Config{
				AlgorithmConfig: symmetric.AlgorithmConfig{Algorithm: symmetric.RC5, RC5: &symmetric.RC5Params{W: 32, R: 16, B: 16}},
				Mode:            modes.RandomDelta, Padding: padding.PKCS7,
				Delta: []byte{0, 0, 0, 0, 0, 0, 0, 2},
			},
			IV: []byte{1, 2, 3, 4, 5, 6, 7, 8},
		},
		OriginalSize: 513,
	}
}

func encodeHeader(t *testing.T, meta symmetric.Metadata) []byte {
	t.Helper()
	var data bytes.Buffer
	if err := writeHeader(&data, meta); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func TestWireFormat(t *testing.T) {
	for _, tc := range []struct {
		name string
		meta symmetric.Metadata
		hex  string
	}{
		{"RC5", rc5Header(), "5353464302000000200106020000000000000201080801020304050607080000000000000002201010"},
		{"MacGuffin", symmetric.Metadata{Parameters: symmetric.Parameters{Config: symmetric.Config{
			AlgorithmConfig: symmetric.AlgorithmConfig{Algorithm: symmetric.MacGuffin},
		}}}, "53534643020000000d02000000000000000000000000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected, err := hex.DecodeString(tc.hex)
			if err != nil {
				t.Fatal(err)
			}
			if got := encodeHeader(t, tc.meta); !bytes.Equal(got, expected) {
				t.Fatalf("wire header = %x, want %x", got, expected)
			}
			payload := []byte{4, 5, 6}
			reader := bytes.NewReader(append(expected, payload...))
			metadata, err := readHeader(reader)
			if err != nil {
				t.Fatal(err)
			}
			if got := encodeHeader(t, metadata); !bytes.Equal(got, expected) {
				t.Fatalf("round trip header = %x, want %x", got, expected)
			}
			got, err := io.ReadAll(reader)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("ciphertext = %x, error = %v", got, err)
			}
		})
	}
}

func TestRejectMalformedHeader(t *testing.T) {
	valid := encodeHeader(t, rc5Header())
	for _, tc := range []struct {
		name string
		edit func([]byte) []byte
	}{
		{"truncated prefix", func(data []byte) []byte { return data[:4] }},
		{"truncated header", func(data []byte) []byte { return data[:len(data)-1] }},
		{"wrong magic", func(data []byte) []byte { data[0] = 0; return data }},
		{"unknown version", func(data []byte) []byte { data[4]++; return data }},
		{"empty header", func(data []byte) []byte { clear(data[5:9]); return data }},
		{"overlarge header", func(data []byte) []byte { binary.BigEndian.PutUint32(data[5:9], math.MaxUint32); return data }},
		{"overflowing size", func(data []byte) []byte { data[prefixSize+3] = 0x80; return data }},
		{"overlarge IV", func(data []byte) []byte { data[prefixSize+11] = 255; return data }},
		{"overlarge delta", func(data []byte) []byte { data[prefixSize+12] = 255; return data }},
		{"unknown algorithm", func(data []byte) []byte { data[prefixSize] = 255; return data }},
		{"inconsistent RC5 length", func(data []byte) []byte { data[prefixSize+11]--; return data }},
		{"inconsistent MacGuffin length", func(data []byte) []byte { data[prefixSize] = algorithmMac; return data }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readHeader(bytes.NewReader(tc.edit(bytes.Clone(valid)))); err == nil {
				t.Fatal("accepted malformed header")
			}
		})
	}
}

type headerWriter func([]byte) (int, error)

func (w headerWriter) Write(data []byte) (int, error) { return w(data) }

func TestRejectUnencodableHeader(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*symmetric.Metadata)
	}{
		{"negative size", func(meta *symmetric.Metadata) { meta.OriginalSize = -1 }},
		{"long IV", func(meta *symmetric.Metadata) { meta.IV = make([]byte, 17) }},
		{"missing RC5 parameters", func(meta *symmetric.Metadata) { meta.RC5 = nil }},
		{"unrepresentable RC5 word", func(meta *symmetric.Metadata) { meta.RC5.W = 256 }},
		{"alien RC5 parameters", func(meta *symmetric.Metadata) { meta.Algorithm = symmetric.MacGuffin }},
		{"unknown algorithm", func(meta *symmetric.Metadata) { meta.Algorithm = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := rc5Header()
			tc.edit(&meta)
			if err := writeHeader(io.Discard, meta); err == nil {
				t.Fatal("encoded invalid metadata")
			}
		})
	}
	sentinel := errors.New("write failure")
	for _, want := range []error{sentinel, io.ErrShortWrite} {
		writer := headerWriter(func(p []byte) (int, error) {
			if want == io.ErrShortWrite {
				return len(p) - 1, nil
			}
			return 0, sentinel
		})
		if err := writeHeader(writer, rc5Header()); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
}
