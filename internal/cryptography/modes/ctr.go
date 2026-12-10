package modes

import (
	"context"
	"errors"
)

var ErrCounterExhausted = errors.New("cipher counter exhausted")

func (p *BlockModeProcessor) ctr(ctx context.Context, dst, src []byte, state *modeState) error {
	size := p.blockSize
	prefix := min(len(src), size-state.used)
	remaining := len(src) - prefix
	count := remaining / size
	if remaining%size != 0 {
		count++
	}

	if count > 0 {
		last := make([]byte, size)
		if state.exhausted || !counterAt(last, state.register, p.delta, count-1) {
			return ErrCounterExhausted
		}
	}
	if prefix > 0 {
		xor(dst[:prefix], src[:prefix], state.stream[state.used:state.used+prefix])
		state.used += prefix
		dst, src = dst[prefix:], src[prefix:]
	}
	full := len(src) / size
	if full > 0 {
		p.runRanges(ctx, full, func(start, end int) {
			counter, stream := make([]byte, size), make([]byte, size)
			counterAt(counter, state.register, p.delta, start)
			for i := start; i < end && ctx.Err() == nil; i++ {
				offset := i * size
				p.block.Encrypt(stream, counter)
				xor(dst[offset:offset+size], src[offset:offset+size], stream)
				if i+1 < end {
					addCounter(counter, p.delta)
				}
			}
		})
		state.exhausted = !counterAt(state.register, state.register, p.delta, full)
	}
	if tail := full * size; tail < len(src) && ctx.Err() == nil {
		p.block.Encrypt(state.stream, state.register)
		xor(dst[tail:], src[tail:], state.stream[:len(src)-tail])
		state.used = len(src) - tail
		state.exhausted = !addCounter(state.register, p.delta)
	}
	return nil
}
