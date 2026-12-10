package modes

type Mode uint8

const (
	ECB Mode = iota
	CBC
	PCBC
	CFB
	OFB
	CTR
	RandomDelta
)

func (m Mode) RequiresFullBlocks() bool {
	return m == ECB || m == CBC || m == PCBC
}
