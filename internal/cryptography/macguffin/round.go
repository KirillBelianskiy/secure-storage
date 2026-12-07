package macguffin

func roundFunction(a, b, c uint16, key [3]uint16) uint16 {
	A, B, C := a^key[0], b^key[1], c^key[2]
	var result uint16
	for i := range SBoxCount {
		value := sboxes[i][sboxIndex(A, B, C, i)]
		result |= uint16(value) << (2 * i)
	}

	return result
}

func sboxIndex(a, b, c uint16, box int) uint8 {
	a1, a2 := bitAt(a, inputPermutation[box][0]), bitAt(a, inputPermutation[box][1])
	b1, b2 := bitAt(b, inputPermutation[box][2]), bitAt(b, inputPermutation[box][3])
	c1, c2 := bitAt(c, inputPermutation[box][4]), bitAt(c, inputPermutation[box][5])

	return uint8(a1 | a2<<1 | b1<<2 | b2<<3 | c1<<4 | c2<<5)
}

func bitAt(word uint16, position uint8) uint16 {
	return (word >> position) & 1
}

func (cipher *MacGuffin) encryptWords(block [4]uint16) [4]uint16 {
	for i := range Rounds {
		l, a, b, c := block[0], block[1], block[2], block[3]
		newL := l ^ roundFunction(a, b, c, cipher.subkeys[i])
		block[0], block[1], block[2], block[3] = a, b, c, newL
	}

	return block
}

func (cipher *MacGuffin) decryptWords(block [4]uint16) [4]uint16 {
	for i := range Rounds {
		a, b, c, l := block[0], block[1], block[2], block[3]
		newL := l ^ roundFunction(a, b, c, cipher.subkeys[Rounds-i-1])
		block[0], block[1], block[2], block[3] = newL, a, b, c
	}

	return block
}
