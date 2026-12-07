package macguffin

func (cipher *MacGuffin) expandKey(key []byte) {
	cipher.subkeys = [Rounds][3]uint16{}

	t := readBlock(key[:BlockSize])
	for i := range Rounds {
		t = cipher.encryptWords(t)
		cipher.subkeys[i][0], cipher.subkeys[i][1], cipher.subkeys[i][2] = t[0], t[1], t[2]
	}

	t = readBlock(key[BlockSize:])
	for i := range Rounds {
		t = cipher.encryptWords(t)

		cipher.subkeys[i][0] ^= t[0]
		cipher.subkeys[i][1] ^= t[1]
		cipher.subkeys[i][2] ^= t[2]
	}
}
