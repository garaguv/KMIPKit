//go:build !kmipkit_no_async

package kmipkit_test

import (
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The asynchronous pool takes the same settings: its options, a call, and
// a batch.
func TestTheAsynchronousPoolTakesTheSameSettings(t *testing.T) {
	s := needServer(t)
	profile, err := kmipkit.FindProfile(cosmianKMS, cosmianKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	options := echoOptions(s, kmipkit.EncodingJSON)
	options.Profile = profile
	pool, err := kmipkit.NewAsyncPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	contains(t, sent(t, pool, nil), maskNumber, objectTypeHex)
	byName := &kmipkit.CallOptions{MaskNames: kmipkit.MaskNamesByName}
	contains(t, sent(t, pool, byName), maskNames, objectTypeHex)
	pending, err := pool.Go(createRequest(), nil, byName, nil)
	if err != nil {
		t.Fatal(err)
	}
	<-pending.Done
	contains(t, echoed(t, pending.Err), maskNames)
	expect(t, pool.ValidateRequest(createRequest(), byName) == nil, "validate")
	if _, err := pool.PreviewRequest(createRequest(), byName); err != nil {
		t.Fatal(err)
	}

	batch := pool.NewBatch()
	batch.MaskNames = kmipkit.MaskNamesByName
	receipt := added(batch.Add(createRequest(), nil))
	results, err := pool.SendBatch(ctx, batch)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, echoed(t, results.Err(receipt)), maskNames, objectTypeHex)
}
