//go:build kmipkit_no_async

package agility

import (
	"context"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// asItIs is client: there are no asynchronous pools (async.go).
func asItIs(client sender) sender { return client }

func sendBatch(ctx context.Context, _ sender, batch *kmipkit.Batch) (*kmipkit.BatchResults, error) {
	return batch.Send(ctx)
}
