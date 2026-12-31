# Batches and asynchronous operations

Part of the [Go guide](../go.md). Two things KMIP calls by names that mean
something else in Go: a *batch* is several requests in one message, and an
*asynchronous operation* is one the server performs later. Neither is about
goroutines or channels; those are in
[goroutines, pools and contexts](concurrency.md).

## Several requests in one message

The program is
[`examples/batch`](../../bindings/go/examples/batch/main.go):

<!-- go-example: bindings/go/examples/batch/main.go -->
```go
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
		common.Retire(ctx, client, key)
		return err
	}
	defer fetched.Wipe()
	bytes, err := kmipkit.ObjectKeyBytes(fetched.Object, client.Version())
	if err != nil {
		common.Retire(ctx, client, key)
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
		common.Retire(ctx, client, key)
		return err
	}
	fmt.Println("destroy:", outcome(results.Err(destroy)))
	fmt.Println("get after destroy:", outcome(results.Err(getAgain)))
	// The key must be gone whatever the second request said.
	if err := results.Err(destroy); err != nil {
		common.Retire(ctx, client, key)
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
```

Against the test server of the repository, with the variables of
[the first request](../go.md#the-first-request) and `go run
./examples/batch`, it prints:

<!-- go-output: batch -->
```text
one message created fake-1 and returned its 32 bytes
destroy: done
get after destroy: refused (KMIP server: Get refused (Object Destroyed): "fake-1 is destroyed")
```

- **`client.NewBatch()`** makes an empty batch, for one goroutine at a time, sent
  once ([below](#a-batch-is-sent-once)). An `AsyncPool` has it too. If the client
  is closed, using the batch says it (`ErrClosed`).
- **`batch.Add(request, response)`** adds a request with the response it is
  to fill (`nil` when only success matters, as for the *Destroy* above), and
  returns a `Receipt`, which is of this batch: any other refuses it. The request
  is read here: what you change in it afterwards is not sent, and a `[]byte` of
  it can be erased at once. One that the KMIP version of the connection does not
  have, or that cannot be written, is an error here, and the batch keeps the
  others. The request is one a [shortcut](shortcuts.md)
  builds (`kmipkit.NewAESKeyRequest(256, ...)`, Rust's
  `client.create_aes_key(256).into_request()`) or one written whole. The response
  must be of the request's operation.
  `batch.Len()` is how many it has; printing a batch names its operations
  and nothing of what they hold.
- **`kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)`** is the
  *ID Placeholder*: the object of the last request of the batch that had
  one. The server keeps it; the client never sees the identifier in
  between. Other values of `UniqueIdentifier` name other objects the
  server remembers, and `kmipkit.IndexID(n)` is the nth identifier of the
  batch, counting from 0; a negative number counts back.
- **Data, too.** `kmipkit.DataOutputOf(kmipkit.DataEncrypt)` in place of
  `DataBytes` is the output of an earlier *Encrypt* of the batch, and
  `kmipkit.DataIndex(n)` the nth data the batch produced, counting from 0 (a
  request that gives no data does not count); a negative number counts back. The
  shortcuts take data as bytes: set `Data` on the request one built
  ([how](shortcuts.md#a-field-no-shortcut-covers)).
- **`client.SendBatch(ctx, batch)`** sends it and waits, as any request. The batch
  is of that client.

### A batch is sent once

Sending a batch again would repeat every request it has, also those that worked
(a second key, a second destruction). So after it is sent, adding to it and sending
it again are an error of kind `StatusInvalidRequest`, and another has to be made. If
the error of `SendBatch` says that nothing was sent (`NothingWasSent`: a batch with
no request, a request hook that refused, a server that cannot be reached), or is that
of a context that had ended, the batch stays as it was, and can be sent again, with
the fields it has then: one that was taken back (`batch.ClientCorrelationValue = ""`)
is not sent.

A batch with no request fails with `StatusInvalidRequest`, and nothing is sent.

### Each request has its own outcome

`SendBatch` returns an error only if the message could not be exchanged or
the answer is not valid KMIP. A request the server refuses does not: its
error is what `results.Err(receipt)` returns for that request, the same
`*Error` it would have been alone.

**`results.Payload(receipt)`** is the payload of an answer that could not be
read, as an item with every field the server sent, and of the answer to a
request of `AddOperation` ([a payload you write
yourself](requests.md#a-payload-you-write-yourself)). For a request the server
refused it returns its error. For a response that was read it is an error of
kind `StatusInvalidArgument`, unless the batch said `KeepPayloads` before it was
sent, from 1.5.0 on: then every answer has its payload, and is kept twice.

| `results.Err(receipt)` | Meaning |
|---|---|
| `nil` | The server performed it, and its response was filled. |
| an `*Error` of the kind `StatusServer` | The server refused or failed this request. |
| one of the kind `StatusNotPerformed` | The server never got to it: an earlier request failed and the batch stopped there. |
| one of the kind `StatusInvalidResponse` | The answer to it is not valid, or is about another object than the request named (for a request by the placeholder, about an object no earlier request of the batch was answered with; a request that goes on with a multi-part operation, by its *Correlation Value*, is not compared; [decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)). `batch.IdentifierCheck = kmipkit.IdentifierCheckOff` does not compare. |
| one of the kind `StatusPending` | The server will perform it later ([below](#asynchronous-operations)). |

What the server does with the rest of a batch when a request fails is
`batch.ErrorContinuation`: `BatchErrorContinuationOptionStop` is what
happens when nothing is said, `BatchErrorContinuationOptionContinue` goes
on with the next request, `BatchErrorContinuationOptionUndo` asks the
server to undo those already performed, where it can.

### Caveats

- **Retries.** After a lost connection a batch is sent again only if every
  request in it only reads, or is of an operation `Retry` names (`Also`)
  ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)).
- **Credentials** of the client are sent with the batch as with any
  request.
- **`CallOptions` do not go into a batch.** `batch.Add` takes the request
  alone; the batch itself says what a call would, for its whole message:
  `batch.Asynchronous` whether the server may answer later, and
  `batch.MaskNames`, `batch.EnumerationNames` and the other settings of
  [`CallOptions`](settings.md#a-batch) how the message is written and its
  response read, before what the connection and its profile say. A batch
  that says nothing is written as the connection says (an example
  [below](#a-batchs-own-settings)). `batch.ValuesAsGiven`, from 1.5.0 on, is
  for the requests added after it is set.
- **Vendor fields** are given to one request:
  `batch.Extensions(receipt, []*kmipkit.Item{item})` sends them after the
  fields of that request, and of no other. Called again, it adds. From 1.4.0
  on ([vendors](vendors.md#sending)).
- **Each response names its object.** A response to a request on one
  object must name the object the request named, and one to a request by
  the ID placeholder an object an earlier request of the batch was
  answered with (one that goes on with a multi-part operation, by its
  *Correlation Value*, is not compared); otherwise `results.Err(receipt)` is an error of kind
  `StatusInvalidResponse`. `batch.IdentifierCheck =
  kmipkit.IdentifierCheckOff` stops the comparison for the batch
  ([settings](settings.md#a-response-about-another-object)).
- **The raw message.** `results.Raw(kmipkit.EncodingTTLV)` (or JSON, XML)
  is the response message as it arrived, readable even when no request
  succeeded; `results.Wipe()` erases it. `results.Len()` is how many
  requests there were, and printing the results says how many failed,
  never what they held.
- **JSON and one server.** Eviden KMS (formerly Cosmian KMS) 5.30.0 does not read the
  placeholder in JSON unless the client writes enumerations in hexadecimal,
  which its profile does ([connecting](connecting.md#a-servers-profile),
  [interop.md](../interop.md)). In TTLV it does.
- **Pools.** A `Pool` has no `SendBatch`: `Acquire` a client and send the
  batch with it. An `AsyncPool` has `SendBatch` and `GoBatch`
  ([the asynchronous pool](concurrency.md#the-asynchronous-pool)).

### A batch's own settings

A batch is one message, and says how that message is written with the same
fields `CallOptions` has ([settings](settings.md#a-batch)):

```go
func batchWithMasksAsNumbers(client *kmipkit.Client, requests ...kmipkit.Request) (*kmipkit.Batch, error) {
	batch := client.NewBatch()
	batch.MaskNames = kmipkit.MaskNamesNumber // for this message only
	for _, request := range requests {
		if _, err := batch.Add(request, nil); err != nil {
			return nil, err
		}
	}
	return batch, nil
}
```


### Keeping an output on the server (Ephemeral)

Program: [`reencrypt`](../../bindings/go/examples/reencrypt/main.go).
Against the test server, `go run ./examples/reencrypt` prints:

<!-- go-output: reencrypt -->
```text
the plaintext came back: false
encrypted again with the new key: 23 bytes
the new key opens it: the payroll of December
```

Each request of a batch answers with its output. A request can ask the
server to keep its *Data* instead (*Ephemeral*), and a later request names
it with `kmipkit.DataOutputOf(...)`. So data moves to a new key, or to a
new algorithm, without the plaintext ever reaching the program:

```go
func reencryptOnce(ctx context.Context, client *kmipkit.Client, gcm *kmipkit.Item, oldKey, newKey kmipkit.ID, stored *kmipkit.EncryptResponse) (*kmipkit.EncryptResponse, error) {
	batch := client.NewBatch()
	var decrypted kmipkit.DecryptResponse
	var encrypted kmipkit.EncryptResponse
	decrypt, err := batch.Add(kmipkit.NewDecryptRequest(oldKey, stored.Data, kmipkit.WithParameters(gcm),
		kmipkit.WithIV(stored.IVCounterNonce), kmipkit.WithTag(stored.AuthenticatedEncryptionTag)), &decrypted)
	if err != nil {
		return nil, err
	}
	encrypt, err := batch.Add(&kmipkit.EncryptRequest{
		UniqueIdentifier:        newKey,
		CryptographicParameters: gcm,
		Data:                    kmipkit.DataOutputOf(kmipkit.DataDecrypt), // what the Decrypt produced
	}, &encrypted)
	if err != nil {
		return nil, err
	}
	if err := batch.Ephemeral(decrypt); err != nil { // its output stays on the server
		return nil, err
	}
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(results.Err(decrypt), results.Err(encrypt)); err != nil {
		return nil, err
	}
	return &encrypted, nil // decrypted.Data is nil
}
```

The *Decrypt* takes back the IV and the tag that the first *Encrypt*
returned (AES-GCM has both), and the new ciphertext is
kept with its own: without them neither opens. `gcm` is the *Cryptographic
Parameters* of the three: the mode, its *IV Length* and *Tag Length*, which GCM needs, and *Random
IV*, for the server to make the IV.

- **`batch.Ephemeral(receipt)`** marks a request already added; a receipt
  the batch does not have is an error of the kind `StatusInvalidArgument`.
  KMIP 2.0 and 2.1 write it as the Boolean true, KMIP 3.0 as the
  *Ephemeral* enumeration *Data*; both mean "the Data output of the
  operation is not returned". The response of that request has a nil
  `Data`.
- **Whether a server does it** is its own matter: one that ignores
  *Ephemeral* returns the plaintext anyway, one that does not keep outputs
  may refuse the *Encrypt*, and one may encrypt something else, as Eviden KMS
  5.30.0 does
  ([D27](../interop/cosmian-kms-5.31.0.md#d27-data-naming-an-earlier-output-is-encrypted-as-bytes)).
  Try it once against each server with a test key before relying on it. The
  [verification of a server](../interop.md) measures all three, in its table
  *Crypto-agility*.
- **Operations whose answer must have *Data*** (*RNG Retrieve*,
  *Encapsulate*) cannot be read without it: `results.Err`
  is an error for them. Use it with those whose output another request
  takes.

### Requests that do not depend on one another

A server performs the requests in the order they were added in. `Batch.AnyOrder`
lets it choose the order (the *Batch Order Option*, false), when none names
the object of another. KMIP 2.0 and 2.1 only: 3.0 has no such field, and
sending the batch is a `StatusInvalidRequest`, with nothing sent. From 1.4.0 on.

Each answer then has to say which request it is of (the *Unique Batch Item
ID*). If one of several does not, sending the batch is a `StatusInvalidResponse`, with
`IdentifierCheckOff` too: the order of the answers says nothing here.

## Asynchronous operations

A server may take a request and perform it later. It does so only when the
request lets it, with [`CallOptions`](requests.md#more-than-the-fields-calloptions)
(Rust's `.asynchronous(...)`; the request may be one a shortcut built,
`kmipkit.NewAESKeyRequest(256)`):

```go
func createLater(ctx context.Context, client *kmipkit.Client, request *kmipkit.CreateRequest) (*kmipkit.CreateResponse, error) {
	var created kmipkit.CreateResponse
	err := client.SendWith(ctx, request, &created,
		&kmipkit.CallOptions{Asynchronous: kmipkit.AsynchronousIndicatorOptional})
	var pending *kmipkit.Error
	switch {
	case err == nil: // the server answered at once
		return &created, nil
	case !errors.As(err, &pending) || pending.Kind != kmipkit.StatusPending:
		return nil, err
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
		// The answer to Poll is that of the operation polled.
		polled, err := client.Poll(ctx, &kmipkit.PollRequest{
			AsynchronousCorrelationValue: pending.CorrelationValue})
		if err == nil {
			return &created, polled.Into(&created, client.Version())
		}
		if !errors.Is(err, kmipkit.StatusPending) {
			return nil, err
		}
	}
}
```

| `CallOptions.Asynchronous` | The server |
|---|---|
| `0`, or `AsynchronousIndicatorProhibited` | must answer now. |
| `AsynchronousIndicatorOptional` | may answer *Operation Pending*: the call returns an `*Error` of the kind `StatusPending`, with the *Asynchronous Correlation Value* in `CorrelationValue`. |
| `AsynchronousIndicatorMandatory` | must perform it asynchronously. |

With the correlation value: `client.Poll` asks for the result, which
`PollResponse.Into` reads as the response of the operation,
`client.Cancel` asks the server to stop, and, from KMIP 2.1,
`client.Process` asks it to start without waiting and
`client.QueryAsynchronousRequests` lists what is pending.

`StatusPending` is the one kind of error that is not a failure.

`client.WaitFor(ctx, pending.CorrelationValue, time.Minute)` is that loop in one call: it asks until the server has the
answer, the time ends or `ctx` does, with pauses that grow (the `WaitOption`s `WithEvery`, `WithSilence` and `WithCall` say more; `NoLimit` is as long as it
takes, and `NoWait` one *Poll*). Every error has the value to wait again with, and a *Poll* whose answer was lost is told as
such, and never as `StatusPending`: `ErrorValues.Interrupted`. `Pool` and `AsyncPool` have it too. To
close the client waits for the wait to end; to close the pool stops it. From 2.0.0 on.
