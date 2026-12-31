# Poll (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

A request sent with an *Asynchronous Indicator* may be answered with an
*Asynchronous Correlation Value* instead of a result. *Poll* asks for
that result: it is pending, or it is the answer the request would have
had.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Poll` |
| Request | `PollRequest` |
| Response | `PollResponse` |

<!-- /generated -->

## Basic example

Asks for a key pair without waiting for it, and then asks every second
whether it is done.

```go
func createPairLater(ctx context.Context, client *kmipkit.Client) error {
	request, err := kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 4096, kmipkit.KeyPurposeSign)
	if err != nil {
		return err
	}
	err = client.SendWith(ctx, request, nil,
		&kmipkit.CallOptions{Asynchronous: kmipkit.AsynchronousIndicatorMandatory})
	var pending *kmipkit.Error
	for errors.As(err, &pending) && pending.Kind == kmipkit.StatusPending {
		time.Sleep(time.Second)
		var answer *kmipkit.PollResponse
		answer, err = client.Poll(ctx, &kmipkit.PollRequest{
			AsynchronousCorrelationValue: pending.CorrelationValue})
		if err == nil {
			var pair kmipkit.CreateKeyPairResponse // the answer is that of Create Key Pair
			if err = answer.Into(&pair, client.Version()); err == nil {
				fmt.Println(pair.PrivateKeyUniqueIdentifier.Text)
			}
		}
	}
	return err
}
```

`Into` (from 1.4.0 on) reads the answer as the response of the operation
polled, whichever it is. `answer.Fields` has the same, as items.

## Advanced example

A request that has two minutes to finish. The program asks less and less
often, and when the time is over it cancels the request, so that the server
does not go on with work nobody waits for.

```go
func createWithin(ctx context.Context, client *kmipkit.Client, request *kmipkit.CreateRequest) (kmipkit.ID, error) {
	var created kmipkit.CreateResponse
	err := client.SendWith(ctx, request, &created,
		&kmipkit.CallOptions{Asynchronous: kmipkit.AsynchronousIndicatorOptional})
	var pending *kmipkit.Error
	if !errors.As(err, &pending) || pending.Kind != kmipkit.StatusPending {
		return created.UniqueIdentifier, err // done at once, or refused
	}
	correlation := pending.CorrelationValue

	deadline := time.Now().Add(2 * time.Minute)
	for wait := time.Second; time.Now().Before(deadline); wait = min(2*wait, 15*time.Second) {
		time.Sleep(wait)
		answer, err := client.Poll(ctx, &kmipkit.PollRequest{AsynchronousCorrelationValue: correlation})
		if errors.Is(err, kmipkit.StatusPending) {
			continue
		}
		if err != nil {
			return kmipkit.ID{}, err
		}
		err = answer.Into(&created, client.Version())
		return created.UniqueIdentifier, err
	}

	canceled, err := client.Cancel(ctx, &kmipkit.CancelRequest{AsynchronousCorrelationValue: correlation})
	if err != nil {
		return kmipkit.ID{}, err
	}
	return kmipkit.ID{}, fmt.Errorf("not done in two minutes; its cancellation: %v", canceled.CancellationResult)
}
```

If the cancellation says *Completed*, the key was made after all:
[Cancel](cancel.md#advanced-example) shows what to do then.

The answer of *Poll* does not say in which version it was written, so the program does: that of
the connection, `client.Version()`, or `pool.Version()` of an asynchronous pool. The fields of a vendor that came with it
are in the response (`Extensions`).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValue` | `[]byte` | **Required.** *Asynchronous Correlation Value* of the request polled. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Fields` | `[]*Item` | The fields of the payload, except those with a vendor's tag. |

## What can go wrong

- **Asking without a pause**: wait between one and the next.
- **A limit looked at between requests**: one on its way can take as long as the timeout of the connection.
- **The value may be of no use twice**: once the result is given, the server may forget it.
- **The server did it at once**: one that is asked to answer later may not, and the first answer is the result.

## Related

[Cancel](cancel.md), [Process](process.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
