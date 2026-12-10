package modes

import "context"

func (p *BlockModeProcessor) cfb(ctx context.Context, dst, src []byte, state *modeState, decrypt bool) {
	size := p.blockSize
	if !decrypt {
		for len(src) > 0 && ctx.Err() == nil {
			n := p.cfbSegment(dst, src, state, false)
			dst, src = dst[n:], src[n:]
		}
		return
	}

	if state.used < size {
		n := p.cfbSegment(dst, src, state, true)
		dst, src = dst[n:], src[n:]
	}
	count := len(src) / size
	if count > 0 {
		p.runRanges(ctx, count, func(start, end int) {
			stream := make([]byte, size)
			for i := start; i < end && ctx.Err() == nil; i++ {
				offset := i * size
				previous := state.register
				if i > 0 {
					previous = src[offset-size : offset]
				}
				p.block.Encrypt(stream, previous)
				xor(dst[offset:offset+size], src[offset:offset+size], stream)
			}
		})
		offset := count * size
		copy(state.register, src[offset-size:offset])
		dst, src = dst[offset:], src[offset:]
	}
	if len(src) > 0 && ctx.Err() == nil {
		p.cfbSegment(dst, src, state, true)
	}
}

func (p *BlockModeProcessor) cfbSegment(dst, src []byte, state *modeState, decrypt bool) int {
	if state.used == p.blockSize {
		p.block.Encrypt(state.stream, state.register)
		state.used = 0
	}
	n := min(len(src), p.blockSize-state.used)
	xor(dst[:n], src[:n], state.stream[state.used:state.used+n])
	ciphertext := dst[:n]
	if decrypt {
		ciphertext = src[:n]
	}
	copy(state.register[state.used:], ciphertext)
	state.used += n
	return n
}
