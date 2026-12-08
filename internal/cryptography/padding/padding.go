package padding

import (
	"crypto/rand"
	"errors"
	"fmt"
)

type Mode uint8

const (
	Zeros Mode = iota
	ANSIX923
	PKCS7
	ISO10126
)

func Pad(data []byte, blockSize int, mode Mode) ([]byte, error) {
	if err := validate(blockSize, mode); err != nil {
		return nil, err
	}
	reminder := len(data) % blockSize
	var paddingLength int
	if mode == Zeros && reminder == 0 {
		paddingLength = 0
	} else {
		paddingLength = blockSize - reminder
	}

	result := make([]byte, len(data)+paddingLength)
	copy(result, data)

	if paddingLength > 0 {
		if err := fillPadding(result[len(data):], mode); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func Unpad(data []byte, blockSize int, mode Mode) ([]byte, error) {
	if err := validate(blockSize, mode); err != nil {
		return nil, err
	}

	if len(data)%blockSize != 0 {
		return nil, errors.New("invalid data length")
	}

	if len(data) == 0 {
		if mode == Zeros {
			return data, nil
		}
		return nil, errors.New("data does not contain a padding block")
	}

	offset := len(data) - blockSize
	lastBlock := data[offset:]

	usefulLength, err := getUnpaddedLength(lastBlock, mode)
	if err != nil {
		return nil, err
	}

	return data[:offset+usefulLength], nil
}

func FinalBlock(remainder []byte, blockSize int, mode Mode) ([]byte, error) {
	if err := validate(blockSize, mode); err != nil {
		return nil, err
	}

	if len(remainder) >= blockSize {
		return nil, errors.New("invalid remainder length")
	}

	if len(remainder) == 0 && mode == Zeros {
		return nil, nil
	}

	block := make([]byte, blockSize)
	copy(block, remainder)

	if err := fillPadding(block[len(remainder):], mode); err != nil {
		return nil, err
	}

	return block, nil
}

func getUnpaddedLength(lastBlock []byte, mode Mode) (int, error) {
	if mode == Zeros {
		length := len(lastBlock)
		for length > 0 && lastBlock[length-1] == 0 {
			length--
		}
		return length, nil
	}

	if len(lastBlock) == 0 {
		return 0, errors.New("ciphertext does not contain a padding block")
	}

	count := int(lastBlock[len(lastBlock)-1])
	if count == 0 || (count) > len(lastBlock) {
		return 0, errors.New("invalid padding length")
	}

	padding := lastBlock[len(lastBlock)-count:]
	if mode == PKCS7 {
		for _, value := range padding {
			if value != byte(count) {
				return 0, errors.New("invalid PKCS7 padding")
			}
		}
	} else if mode == ANSIX923 {
		for _, value := range padding[:len(padding)-1] {
			if value != 0 {
				return 0, errors.New("invalid ANSI X.923 padding")
			}
		}
	}
	return len(lastBlock) - count, nil
}

func fillPadding(padding []byte, mode Mode) error {
	if len(padding) == 0 || mode == Zeros {
		return nil
	}

	if mode == ISO10126 && len(padding) > 1 {
		_, err := rand.Read(padding[:len(padding)-1])
		if err != nil {
			return err
		}
	} else if mode == PKCS7 {
		for i := range padding {
			padding[i] = byte(len(padding))
		}
	}
	padding[len(padding)-1] = byte(len(padding))

	return nil
}

func validate(blockSize int, mode Mode) error {
	if blockSize <= 0 || blockSize > 255 {
		return fmt.Errorf("invalid block size: %d", blockSize)
	}

	if mode > ISO10126 {
		return fmt.Errorf("invalid padding mode: %d", mode)
	}

	return nil
}
