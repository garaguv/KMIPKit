//go:build !kmipkit_no_async

package kmipkit_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func TestAsync(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewAsyncPool(s.options(), 3)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	defer pool.Close()
	expect(t, pool.Version() == kmipkit.Version21 && pool.Size() == 3 && pool.Idle() == 1, "pool")

	ask := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key")}
	expect(t, pool.ValidateRequest(ask, nil) == nil, "validate")
	preview, err := pool.PreviewRequest(ask, nil)
	expect(t, err == nil && strings.Contains(preview, "a-key"), "preview")
	var failure *kmipkit.Error
	err = pool.ValidateRequest(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.NameID("a-key")}, nil)
	expect(t, errors.As(err, &failure) && failure.NotInVersion, "not in version")

	// Many requests in flight on one thread of the library.
	const keys = 6
	done := make(chan *kmipkit.Pending, keys+1)
	for range keys {
		_, err := pool.Go(aesKey("go-async-key"), &kmipkit.CreateResponse{}, nil, done)
		expect(t, err == nil, "go")
	}
	_, err = pool.Go(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("no-such-object")}, nil, nil, done)
	expect(t, err == nil, "go refused")
	_, err = pool.Go(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.ID{Kind: 77}}, nil, nil, done)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "unreadable request")
	created, refused := 0, 0
	for range keys + 1 {
		pending := <-done
		if pending.Err != nil {
			expect(t, errors.Is(pending.Err, kmipkit.StatusServer), "refused")
			refused++
			continue
		}
		created++
		id := pending.Response.(*kmipkit.CreateResponse).UniqueIdentifier
		_, err := pool.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: id})
		expect(t, err == nil, "destroy through the pool")
	}
	expect(t, created == keys && refused == 1, "answers")

	// A batch, the second naming the object of the first.
	none, err := pool.GoBatch(kmipkit.NewBatch(), nil)
	if err != nil {
		t.Fatal(err)
	}
	<-none.Done
	expect(t, kindOf(none.Err) == kmipkit.StatusInvalidRequest && errors.Is(none.Err, kmipkit.StatusInvalidArgument), "empty batch")
	batch := kmipkit.NewBatch()
	var made kmipkit.CreateResponse
	var gone kmipkit.DestroyResponse
	batch.Add(aesKey("go-async-batch"), &made)
	batch.Add(&kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)}, &gone)
	results, err := pool.SendBatch(ctx, batch)
	expect(t, err == nil && results.Len() == 2 && results.Err(0) == nil && results.Err(1) == nil, fmt.Sprint("batch: ", err))
	expect(t, made.UniqueIdentifier.Text != "" && made.UniqueIdentifier == gone.UniqueIdentifier, "the same object")

	// A context that ends stops the wait, not the request.
	soon, cancel := context.WithCancel(ctx)
	cancel()
	_, err = pool.Get(soon, ask)
	expect(t, err == context.Canceled, "cancelled")
	options := s.options()
	options.CancelledError = true
	another, err := kmipkit.NewAsyncPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer another.Close()
	_, err = another.Get(soon, ask)
	expect(t, errors.As(err, &failure) && failure.NothingWasSent && errors.Is(err, context.Canceled), "cancelled, and says so")

	// One that is sent once.
	once := kmipkit.NewBatchOnce()
	receipt := once.Add(&kmipkit.DiscoverVersionsRequest{}, nil)
	results, err = pool.SendBatch(ctx, once)
	expect(t, err == nil && results.Err(receipt) == nil, "a batch sent once")
	_, err = pool.SendBatch(ctx, once)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "sent twice")
}

// A raw send through the pool gives the payload as the server sent it: the
// attribute the server of the test writes against KMIP (a Short Unique
// Identifier as a Text String) is there, whether nobody, the call or the
// pool's settings say to keep such attributes apart.
func TestAsyncSendRaw(t *testing.T) {
	s := needServer(t)
	client, err := kmipkit.Connect(s.options())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	id := createKey(t, client, "go-async-raw")
	client.Close()
	pool, err := kmipkit.NewAsyncPool(s.options(), 2)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	defer pool.Close()
	keptOptions := s.options()
	keptOptions.UnreadableAttributes = kmipkit.UnreadableAttributesKeep
	kept, err := kmipkit.NewAsyncPool(keptOptions, 1)
	if err != nil {
		t.Fatalf("asynchronous pool that keeps: %v", err)
	}
	defer kept.Close()

	attributesOf := &kmipkit.GetAttributesRequest{UniqueIdentifier: kmipkit.TextID(id)}
	keep := &kmipkit.CallOptions{UnreadableAttributes: kmipkit.UnreadableAttributesKeep}
	done := make(chan *kmipkit.Pending, 3)
	for _, sent := range []struct {
		pool    *kmipkit.AsyncPool
		options *kmipkit.CallOptions
	}{{pool, nil}, {pool, keep}, {kept, nil}} {
		_, err := sent.pool.GoRaw(attributesOf, sent.options, done)
		expect(t, err == nil, fmt.Sprint("go raw: ", err))
	}
	for range 3 {
		pending := <-done
		expect(t, pending.Err == nil && pending.Payload != nil &&
			pending.Payload.Tag == kmipkit.TagResponsePayload, fmt.Sprint("raw payload: ", pending.Err))
		if pending.Payload == nil {
			continue
		}
		shortID := pending.Payload.Child(kmipkit.TagAttributes).Child(kmipkit.TagShortUniqueIdentifier)
		expect(t, shortID != nil && shortID.Type == kmipkit.ItemTypeTextString, "raw keeps every attribute")
	}
	// A typed answer does set it apart.
	read, err := kept.GetAttributes(ctx, attributesOf)
	expect(t, err == nil && len(read.UnreadAttributes) == 1, fmt.Sprint("typed sets it apart: ", err))

	payload, err := pool.SendRaw(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}, nil)
	expect(t, err == nil && payload.Child(kmipkit.TagSymmetricKey) != nil, fmt.Sprint("send raw: ", err))
	_, err = pool.SendRaw(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("no-such-object")}, nil)
	expect(t, errors.Is(err, kmipkit.StatusServer), "raw refused")
	_, err = pool.SendRaw(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.ID{Kind: 77}}, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "unreadable request")
	_, err = pool.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID(id)})
	expect(t, err == nil, "destroy")
}
