package padding

import (
	"bytes"
	"fmt"
	"testing"
)

func TestPad(t *testing.T) {
	tests := []struct {
		name string
		mode Mode
		want []byte
	}{
		{"Zeros", Zeros, []byte{1, 2, 3, 4, 5, 0, 0, 0}},
		{"ANSIX923", ANSIX923, []byte{1, 2, 3, 4, 5, 0, 0, 3}},
		{"PKCS7", PKCS7, []byte{1, 2, 3, 4, 5, 3, 3, 3}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Pad([]byte{1, 2, 3, 4, 5}, 8, tt.mode)

			if err != nil || !bytes.Equal(got, tt.want) {
				t.Fatalf("Pad = %x, %v; want %x", got, err, tt.want)
			}
		})
	}
}

func TestPadISO10126(t *testing.T) {
	input := []byte{1, 2, 3, 4, 5}

	got, err := Pad(input, 8, ISO10126)
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 8 ||
		!bytes.Equal(got[:5], input) ||
		got[7] != 3 {
		t.Fatalf("invalid ISO10126 padding: %x", got)
	}
}

func TestUnpad(t *testing.T) {
	tests := []struct {
		name string
		mode Mode
		data []byte
	}{
		{"Zeros", Zeros, []byte{1, 2, 3, 4, 5, 0, 0, 0}},
		{"ANSIX923", ANSIX923, []byte{1, 2, 3, 4, 5, 0, 0, 3}},
		{"PKCS7", PKCS7, []byte{1, 2, 3, 4, 5, 3, 3, 3}},
		{"ISO10126", ISO10126, []byte{1, 2, 3, 4, 5, 0xab, 0xcd, 3}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Unpad(tt.data, 8, tt.mode)

			if err != nil || !bytes.Equal(got, []byte{1, 2, 3, 4, 5}) {
				t.Fatalf("Unpad = %x, %v", got, err)
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	for _, mode := range []Mode{Zeros, ANSIX923, PKCS7, ISO10126} {
		for _, size := range []int{1, 4, 8, 16, 255} {
			for _, n := range []int{0, 1, size - 1, size, size + 1, 2 * size} {
				t.Run(
					fmt.Sprintf("mode_%d/block_%d/len_%d", mode, size, n),
					func(t *testing.T) {
						input := bytes.Repeat([]byte{0x41}, n)

						padded, err := Pad(input, size, mode)
						if err != nil {
							t.Fatal(err)
						}

						wantLen := (n/size + 1) * size

						if mode == Zeros && n%size == 0 {
							wantLen = n
						}

						if len(padded) != wantLen {
							t.Fatalf(
								"length = %d; want %d",
								len(padded), wantLen,
							)
						}

						if !bytes.Equal(padded[:n], input) {
							t.Fatal("input prefix changed")
						}

						got, err := Unpad(padded, size, mode)
						if err != nil || !bytes.Equal(got, input) {
							t.Fatalf("round trip failed: %x, %v", got, err)
						}
					},
				)
			}
		}
	}
}

func TestInvalidPadding(t *testing.T) {
	tests := []struct {
		name string
		mode Mode
		data []byte
	}{
		{
			"PKCS7_wrong_byte",
			PKCS7,
			[]byte{1, 2, 3, 4, 5, 3, 2, 3},
		},
		{
			"ANSIX923_nonzero",
			ANSIX923,
			[]byte{1, 2, 3, 4, 5, 1, 0, 3},
		},
		{
			"zero_count",
			PKCS7,
			make([]byte, 8),
		},
		{
			"count_exceeds_block",
			PKCS7,
			bytes.Repeat([]byte{9}, 16),
		},
		{
			"ISO10126_bad_count",
			ISO10126,
			[]byte{1, 2, 3, 4, 5, 6, 7, 9},
		},
		{"not_aligned", PKCS7, []byte{1, 2, 3}},
		{"empty_PKCS7", PKCS7, nil},
		{"empty_ANSIX923", ANSIX923, nil},
		{"empty_ISO10126", ISO10126, nil},
		{"not_aligned_Zeros", Zeros, []byte{1, 2, 3}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Unpad(tt.data, 8, tt.mode); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestInvalidArguments(t *testing.T) {
	tests := []struct {
		size int
		mode Mode
	}{
		{0, PKCS7},
		{-1, PKCS7},
		{256, PKCS7},
		{8, Mode(255)},
	}

	for _, tt := range tests {
		t.Run(
			fmt.Sprintf("block_%d/mode_%d", tt.size, tt.mode),
			func(t *testing.T) {
				if _, err := Pad(nil, tt.size, tt.mode); err == nil {
					t.Error("Pad: expected error")
				}

				if _, err := Unpad(nil, tt.size, tt.mode); err == nil {
					t.Error("Unpad: expected error")
				}

				if _, err := FinalBlock(nil, tt.size, tt.mode); err == nil {
					t.Error("FinalBlock: expected error")
				}
			},
		)
	}
}

func TestFinalBlock(t *testing.T) {
	tests := []struct {
		name  string
		mode  Mode
		input []byte
		want  []byte
	}{
		{
			"Zeros_empty",
			Zeros,
			nil,
			nil,
		},
		{
			"Zeros_partial",
			Zeros,
			[]byte{1, 2, 3},
			[]byte{1, 2, 3, 0, 0, 0, 0, 0},
		},
		{
			"ANSIX923_partial",
			ANSIX923,
			[]byte{1, 2, 3},
			[]byte{1, 2, 3, 0, 0, 0, 0, 5},
		},
		{
			"PKCS7_partial",
			PKCS7,
			[]byte{1, 2, 3},
			[]byte{1, 2, 3, 5, 5, 5, 5, 5},
		},
		{
			"PKCS7_empty",
			PKCS7,
			nil,
			bytes.Repeat([]byte{8}, 8),
		},
		{
			"ANSIX923_empty",
			ANSIX923,
			nil,
			[]byte{0, 0, 0, 0, 0, 0, 0, 8},
		},
		{
			"ISO10126_one_byte",
			ISO10126,
			[]byte{1, 2, 3, 4, 5, 6, 7},
			[]byte{1, 2, 3, 4, 5, 6, 7, 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := bytes.Clone(tt.input)

			got, err := FinalBlock(tt.input, 8, tt.mode)
			if err != nil || !bytes.Equal(got, tt.want) {
				t.Fatalf(
					"FinalBlock = %x, %v; want %x",
					got, err, tt.want,
				)
			}

			if tt.want == nil && got != nil {
				t.Fatal("expected nil block")
			}

			if !bytes.Equal(original, tt.input) {
				t.Fatal("input modified")
			}
		})
	}

	for _, n := range []int{8, 9} {
		if _, err := FinalBlock(make([]byte, n), 8, PKCS7); err == nil {
			t.Errorf("expected error for remainder length %d", n)
		}
	}
}

func TestPadDoesNotModifyInput(t *testing.T) {
	backing := []byte{1, 2, 3, 4, 5, 99, 99, 99}
	original := bytes.Clone(backing)

	got, err := Pad(backing[:5], 8, PKCS7)
	if err != nil {
		t.Fatal(err)
	}

	got[0] = 42

	if !bytes.Equal(backing, original) {
		t.Fatal("input modified or aliased")
	}
}

func TestTrailingZeros(t *testing.T) {
	input := []byte{1, 2, 3, 0, 0}

	for _, mode := range []Mode{Zeros, ANSIX923, PKCS7, ISO10126} {
		padded, err := Pad(input, 8, mode)
		if err != nil {
			t.Fatal(err)
		}

		got, err := Unpad(padded, 8, mode)

		want := input
		if mode == Zeros {
			want = input[:3]
		}

		if err != nil || !bytes.Equal(got, want) {
			t.Errorf(
				"mode %d: got %x, %v; want %x",
				mode, got, err, want,
			)
		}
	}
}
