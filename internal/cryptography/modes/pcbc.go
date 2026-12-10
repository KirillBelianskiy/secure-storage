package modes

import "context"

func (p *BlockModeProcessor) pcbc(ctx context.Context, dst, src, feedback []byte, decrypt bool) {
	size := p.blockSize
	for offset := 0; offset < len(src) && ctx.Err() == nil; offset += size {
		input, output := src[offset:offset+size], dst[offset:offset+size]
		if decrypt {
			p.block.Decrypt(output, input)
			xor(output, output, feedback)
		} else {
			xor(output, input, feedback)
			p.block.Encrypt(output, output)
		}
		xor(feedback, input, output)
	}
}
