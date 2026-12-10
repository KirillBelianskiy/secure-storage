package modes

import (
	"bytes"
	"context"
	"crypto/cipher"
	"errors"
	"runtime"
	"sync/atomic"
)

type Options struct {
	Workers         int
	ConcurrentBlock bool
}

type BlockModeProcessor struct {
	block     cipher.Block
	mode      Mode
	blockSize int
	delta     []byte
	workers   int

	busy    atomic.Bool
	started bool
	decrypt bool
	state   modeState
}

type modeState struct {
	register  []byte
	stream    []byte
	used      int
	exhausted bool
}

func NewProcessor(block cipher.Block, mode Mode, iv, delta []byte) (*BlockModeProcessor, error) {
	return NewProcessorWithOptions(block, mode, iv, delta, Options{})
}

func NewProcessorWithOptions(block cipher.Block, mode Mode, iv, delta []byte, options Options) (*BlockModeProcessor, error) {
	if block == nil {
		return nil, errors.New("cipher is nil")
	}
	size := block.BlockSize()
	if size <= 0 {
		return nil, errors.New("invalid block size")
	}
	if mode > RandomDelta {
		return nil, errors.New("invalid cipher mode")
	}
	if (mode == ECB && len(iv) != 0) || (mode != ECB && len(iv) != size) {
		return nil, errors.New("invalid IV size")
	}
	switch {
	case mode == RandomDelta:
		if len(delta) != size || !nonzero(delta) {
			return nil, errors.New("delta must be a nonzero block-sized integer")
		}
	case len(delta) != 0:
		return nil, errors.New("delta is only used with Random Delta")
	case mode == CTR:
		delta = make([]byte, size)
		delta[size-1] = 1
	}
	workers := options.Workers
	if workers < 0 {
		return nil, errors.New("invalid worker count")
	}
	if workers == 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if !options.ConcurrentBlock {
		workers = 1
	}
	return &BlockModeProcessor{
		block: block, mode: mode, blockSize: size,
		delta: bytes.Clone(delta), workers: workers,
		state: modeState{register: bytes.Clone(iv), stream: make([]byte, size), used: size},
	}, nil
}

func (p *BlockModeProcessor) Transform(input []byte, decrypt bool) ([]byte, error) {
	return p.TransformContext(context.Background(), input, decrypt)
}

func (p *BlockModeProcessor) TransformContext(ctx context.Context, input []byte, decrypt bool) ([]byte, error) {
	if p == nil || p.blockSize == 0 || ctx == nil {
		return nil, errors.New("invalid processor or context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !p.busy.CompareAndSwap(false, true) {
		return nil, errors.New("processor is already in use")
	}
	defer p.busy.Store(false)
	if len(input) == 0 {
		return []byte{}, nil
	}
	if p.started && p.decrypt != decrypt {
		return nil, errors.New("processor direction cannot change")
	}
	if p.mode.RequiresFullBlocks() && len(input)%p.blockSize != 0 {
		return nil, errors.New("input must contain complete blocks")
	}

	state := p.state
	state.register = bytes.Clone(state.register)
	state.stream = bytes.Clone(state.stream)
	output := make([]byte, len(input))
	switch p.mode {
	case ECB:
		p.ecb(ctx, output, input, decrypt)
	case CBC:
		p.cbc(ctx, output, input, state.register, decrypt)
	case PCBC:
		p.pcbc(ctx, output, input, state.register, decrypt)
	case CFB:
		p.cfb(ctx, output, input, &state, decrypt)
	case OFB:
		p.ofb(ctx, output, input, &state)
	case CTR, RandomDelta:
		if err := p.ctr(ctx, output, input, &state); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.state, p.started, p.decrypt = state, true, decrypt
	return output, nil
}
