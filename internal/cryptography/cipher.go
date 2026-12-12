package cryprography

type Block interface {
	BlockSize() int
	Encrypt(sdt, src []byte)
	Decrypt(dst, src []byte)
}
