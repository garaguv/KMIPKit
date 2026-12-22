package kmipkit_test

import (
	"sync"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Every call is one event with its operation and how it ended
// (docs/telemetry.md), and a pool says how many connections it has lent.
func TestACallIsOneEvent(t *testing.T) {
	s := needServer(t)
	var mu sync.Mutex
	var calls []kmipkit.Event
	options := s.options()
	options.Trace = func(event kmipkit.Event) {
		if event.Kind == kmipkit.EventCall {
			mu.Lock()
			calls = append(calls, event)
			mu.Unlock()
		}
	}
	pool, err := kmipkit.NewPool(options, 2)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	client, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	expect(t, pool.InUse() == 1, "in use")
	_, err = client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	expect(t, err == nil, "discover")
	_, err = client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("no-such-object")})
	expect(t, err != nil, "refused")
	client.Close()
	expect(t, pool.InUse() == 0, "given back")

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("calls: %+v", calls)
	}
	expect(t, calls[0].Operation == "Discover Versions" && calls[0].ErrorKind == 0, "first call")
	expect(t, calls[1].Operation == "Get" && calls[1].ErrorKind == kmipkit.StatusServer &&
		calls[1].ResultReason != "" && calls[1].Duration > 0, "second call")
}
