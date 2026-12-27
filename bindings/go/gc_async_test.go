//go:build !kmipkit_no_async

package kmipkit_test

import (
	"errors"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// AsyncPool.Go, Send, GoBatch and the pool's Options.Trace give C handles.
func TestAsyncPoolUnderGCPressure(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.Trace = func(kmipkit.Event) { grow() }
	pool, err := kmipkit.NewAsyncPool(options, 2)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	defer pool.Close()
	underGCPressure(t, 3, 300, func(_, round int) error {
		switch round % 3 {
		case 0:
			done := make(chan *kmipkit.Pending, 1)
			if _, err := pool.Go(serverCall, nil, nil, done); err != nil {
				return err
			}
			grow()
			return (<-done).Err
		case 1:
			_, err := pool.DiscoverVersions(ctx, serverCall)
			return err
		default:
			batch := pool.NewBatch()
			first, second := added(batch.Add(serverCall, nil)), added(batch.Add(serverCall, nil))
			pending, err := pool.GoBatch(batch, nil)
			if err != nil {
				return err
			}
			answered := <-pending.Done
			if answered.Err != nil {
				return answered.Err
			}
			return errors.Join(answered.Results.Err(first), answered.Results.Err(second))
		}
	})
}
