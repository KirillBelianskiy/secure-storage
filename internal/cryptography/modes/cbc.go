package modes

import "context"

func (p *BlockModeProcessor) cbc(ctx context.Context, dst, src, feedback []byte, decrypt bool) {
	size := p.blockSize
	if decrypt {
		p.runRanges(ctx, len(src)/size, func(start, end int) {
			for i := start; i < end && ctx.Err() == nil; i++ {
				offset := i * size
				previous := feedback
				if i > 0 {
					previous = src[offset-size : offset]
				}
				block := dst[offset : offset+size]
				p.block.Decrypt(block, src[offset:offset+size])
				xor(block, block, previous)
			}
		})
		copy(feedback, src[len(src)-size:])
		return
	}

	previous := feedback
	for offset := 0; offset < len(src) && ctx.Err() == nil; offset += size {
		block := dst[offset : offset+size]
		xor(block, src[offset:offset+size], previous)
		p.block.Encrypt(block, block)
		previous = block
	}
	copy(feedback, previous)
}
