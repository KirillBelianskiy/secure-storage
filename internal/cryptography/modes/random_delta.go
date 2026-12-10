package modes

import "math/big"

func counterAt(dst, initial, step []byte, index int) bool {
	if index == 0 {
		copy(dst, initial)
		return true
	}
	var counter, increment, offset big.Int
	increment.SetBytes(step)
	offset.SetUint64(uint64(index))
	offset.Mul(&offset, &increment)
	counter.SetBytes(initial)
	counter.Add(&counter, &offset)
	if counter.BitLen() > 8*len(dst) {
		return false
	}
	counter.FillBytes(dst)
	return true
}

func addCounter(counter, step []byte) bool {
	var carry uint16
	for i := len(counter) - 1; i >= 0; i-- {
		sum := uint16(counter[i]) + uint16(step[i]) + carry
		counter[i], carry = byte(sum), sum>>8
	}
	return carry == 0
}
