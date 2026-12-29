//go:build !kmipkit_no_async

package kmipkit_test

import (
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func init() {
	asyncPoolFor = func(t *testing.T, options *kmipkit.Options) any {
		pool, err := kmipkit.NewAsyncPool(options, 1)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pool.Close() })
		return pool
	}
}
