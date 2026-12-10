package modes

import (
	"context"
	"sync"
)

func (p *BlockModeProcessor) runRanges(ctx context.Context, count int, process func(start, end int)) {
	const minBlocksPerWorker = 256
	workers := min(p.workers, count/minBlocksPerWorker)
	if workers < 2 {
		process(0, count)
		return
	}

	var wg sync.WaitGroup
	start := 0
	for worker := range workers {
		end := start + count/workers
		if worker < count%workers {
			end++
		}
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			if ctx.Err() == nil {
				process(start, end)
			}
		}(start, end)
		start = end
	}
	wg.Wait()
}
