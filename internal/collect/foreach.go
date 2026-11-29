package collect

import (
	"context"
	"sync"
)

// ForEach runs fn(0..n-1) with at most workers goroutines and stops handing
// out work once ctx is cancelled.
func ForEach(ctx context.Context, workers, n int, fn func(i int)) {
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				fn(i)
			}
		}()
	}
outer:
	for i := 0; i < n; i++ {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break outer
		}
	}
	close(jobs)
	wg.Wait()
}
