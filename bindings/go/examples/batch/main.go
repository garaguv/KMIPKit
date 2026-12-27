// Send several requests in one message: a batch.
//
// The server performs the requests of a batch in order and answers them
// all in one message. A request may leave out the object it acts on: the
// server then uses the object of the request before it (the ID
// Placeholder), so a key can be created and read, or created and
// activated, without a round trip in between.
//
//	go run ./examples/batch
package main

import (
	"context"
	"errors"
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

func example(ctx context.Context, client *kmipkit.Client) error {
	// 1. Two requests, one message. Each is added with the response it is
	//    to fill, and gives a receipt to ask for its result. The requests
	//    are those the shortcuts build (NewAESKeyRequest is what
	//    client.CreateAESKey sends). The second names no object but the ID
	//    Placeholder: it acts on the one the first made.
	batch := client.NewBatch()
	var created kmipkit.CreateResponse
	var fetched kmipkit.GetResponse
	create, err := batch.Add(kmipkit.NewAESKeyRequest(256,
		kmipkit.WithName(common.UniqueName("batch")),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)), &created)
	if err != nil {
		return err
	}
	get, err := batch.Add(kmipkit.NewGetRequest(kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)), &fetched)
	if err != nil {
		return err
	}
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		return err
	}
	// The whole message, the key in it; and below, the object read from it.
	defer results.Wipe()
	if err := results.Err(create); err != nil {
		return err
	}
	key := created.UniqueIdentifier
	if err := results.Err(get); err != nil {
		common.Retire(ctx, client, key.Text)
		return err
	}
	defer fetched.Wipe()
	bytes, err := kmipkit.ObjectKeyBytes(fetched.Object, client.Version())
	if err != nil {
		common.Retire(ctx, client, key.Text)
		return err
	}
	defer bytes.Wipe()
	fmt.Printf("one message created %s and returned its %d bytes\n", key, len(bytes))

	// 2. Each request has its own outcome. SendBatch fails only if the
	//    message could not be exchanged; a request the server refuses is
	//    an error of that request alone. By default the server stops at
	//    the first failure; Continue asks it to go on.
	batch = client.NewBatch()
	batch.ErrorContinuation = kmipkit.BatchErrorContinuationOptionContinue
	destroy, err := batch.Add(kmipkit.NewDestroyRequest(key), nil)
	if err != nil {
		return err
	}
	getAgain, err := batch.Add(kmipkit.NewGetRequest(key), nil)
	if err != nil {
		return err
	}
	results, err = client.SendBatch(ctx, batch)
	if err != nil {
		common.Retire(ctx, client, key.Text)
		return err
	}
	fmt.Println("destroy:", outcome(results.Err(destroy)))
	fmt.Println("get after destroy:", outcome(results.Err(getAgain)))
	// The key must be gone whatever the second request said.
	if err := results.Err(destroy); err != nil {
		common.Retire(ctx, client, key.Text)
		return err
	}
	return nil
}

// outcome is what became of one request of a batch.
func outcome(err error) string {
	var failure *kmipkit.Error
	switch {
	case err == nil:
		return "done"
	case errors.As(err, &failure):
		return "refused (" + failure.Message + ")"
	}
	return "refused (" + err.Error() + ")"
}

func main() {
	common.Run(example)
}
