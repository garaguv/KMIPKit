// Metrics of every call from the events of the trace: the operation, how
// long it took and why it failed (EventCall), how long a call waited for a
// connection of a pool (EventPoolWaited), and the connections a pool has
// lent. The module github.com/garaguv/KMIPKit/bindings/go/otel makes
// OpenTelemetry metrics and spans of them; this program prints them, so
// that it needs nothing else.
//
//	go run ./examples/telemetry
package main

import (
	"context"
	"fmt"
	"sync"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

func main() {
	ctx := context.Background()
	// The clients of a pool call the trace from several goroutines.
	var mu sync.Mutex
	calls, failed := 0, 0
	options := common.Options()
	options.Trace = func(event kmipkit.Event) {
		switch event.Kind {
		case kmipkit.EventCall:
			mu.Lock()
			defer mu.Unlock()
			calls++
			if event.ErrorKind != 0 {
				failed++
				fmt.Printf("%s took %v, failed (%v %s)\n", event.Operation, event.Duration, event.ErrorKind, event.ResultReason)
			} else {
				fmt.Printf("%s took %v\n", event.Operation, event.Duration)
			}
		case kmipkit.EventPoolWaited:
			fmt.Printf("waited %v for a connection\n", event.Duration)
		}
	}
	pool, err := kmipkit.NewPool(options, 2)
	if err != nil {
		common.Exit(err)
	}
	defer pool.Close()
	client, err := pool.Acquire(ctx)
	if err != nil {
		common.Exit(err)
	}
	defer client.Close()
	// A pool says how many of its connections are lent: a gauge.
	fmt.Printf("connections in use: %d of %d\n", pool.InUse(), pool.Size())
	key, err := common.CreateAESKey(ctx, client, common.UniqueName("telemetry"), kmipkit.CryptographicUsageMaskEncrypt)
	if err != nil {
		common.Exit(err)
	}
	// A failure is a call too, with its kind and the server's reason.
	_, _ = client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("no such object")})
	common.Retire(ctx, client, key)
	mu.Lock()
	defer mu.Unlock()
	fmt.Printf("%d calls, %d failed\n", calls, failed)
}
