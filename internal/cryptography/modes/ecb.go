package modes

import "context"

func (p *BlockModeProcessor) ecb(ctx context.Context, dst, src []byte, decrypt bool) {
	transform := p.block.Encrypt
	if decrypt {
		transform = p.block.Decrypt
	}
	size := p.blockSize
	p.runRanges(ctx, len(src)/size, func(start, end int) {
		for i := start; i < end && ctx.Err() == nil; i++ {
			offset := i * size
			transform(dst[offset:offset+size], src[offset:offset+size])
		}
	})
}
