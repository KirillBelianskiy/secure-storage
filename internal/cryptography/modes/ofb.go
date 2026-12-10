package modes

import "context"

func (p *BlockModeProcessor) ofb(ctx context.Context, dst, src []byte, state *modeState) {
	for offset := 0; offset < len(src) && ctx.Err() == nil; {
		if state.used == p.blockSize {
			p.block.Encrypt(state.register, state.register)
			state.used = 0
		}
		n := min(len(src)-offset, p.blockSize-state.used)
		xor(dst[offset:offset+n], src[offset:offset+n], state.register[state.used:state.used+n])
		state.used += n
		offset += n
	}
}
