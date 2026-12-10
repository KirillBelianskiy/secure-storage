package modes

import "crypto/subtle"

func nonzero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return true
		}
	}
	return false
}

func xor(dst, a, b []byte) {
	subtle.XORBytes(dst, a, b)
}
