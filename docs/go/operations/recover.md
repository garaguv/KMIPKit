# Recover (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

Once the server answers, the object is at hand again and can be read and
used as before. It may take long if the archive is slow: a server may
answer later, to a request sent asynchronously.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Recover` |
| Request | `RecoverRequest` |
| Response | `RecoverResponse` |

<!-- /generated -->

## Basic example

Brings a key back from the archive and reads it.

```go
func recoverAndGet(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) (kmipkit.Secret, error) {
	if _, err := client.Recover(ctx, &kmipkit.RecoverRequest{UniqueIdentifier: key}); err != nil {
		return nil, err
	}
	got, err := client.Get(ctx, kmipkit.NewGetRequest(key))
	if err != nil {
		return nil, err
	}
	defer got.Wipe()
	return kmipkit.ObjectKeyBytes(got.Object, client.Version())
}
```

## Advanced example

For an archive that takes minutes: the request lets the server answer
later, and the program asks from time to time. The connection is free
meanwhile, and no timeout has to be raised.

```go
func recoverLater(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	err := client.SendWith(ctx, &kmipkit.RecoverRequest{UniqueIdentifier: key}, nil,
		&kmipkit.CallOptions{Asynchronous: kmipkit.AsynchronousIndicatorOptional})
	var pending *kmipkit.Error
	if !errors.As(err, &pending) || pending.Kind != kmipkit.StatusPending {
		return err // nil: it was recovered at once
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err() // the server goes on with it
		case <-time.After(10 * time.Second):
		}
		_, err := client.Poll(ctx, &kmipkit.PollRequest{
			AsynchronousCorrelationValue: pending.CorrelationValue,
		})
		if !errors.Is(err, kmipkit.StatusPending) {
			return err // nil: recovered
		}
	}
}
```

Give it a context with a deadline (`context.WithTimeout`): it bounds the
whole wait.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to recover. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **It takes longer than the client waits**: raise the limit of this exchange and the timeout of the connection, which bounds each read, or send it asynchronously and *Poll*.

## Related

[Archive](archive.md), [Get](get.md), [Poll](poll.md).

<!-- /generated -->
