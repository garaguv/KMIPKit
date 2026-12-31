# Cancel (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The answer has a *Cancellation Result*: *Canceled*, *Unable to Cancel*,
*Completed* (it was already done), *Failed* or *Unavailable* (the server
knows no such request).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Cancel` |
| Request | `CancelRequest` |
| Response | `CancelResponse` |

<!-- /generated -->

## Basic example

Cancels a request that is pending, and reads whether it was.

```go
func cancel(ctx context.Context, client *kmipkit.Client, correlation []byte) error {
	answer, err := client.Cancel(ctx, &kmipkit.CancelRequest{AsynchronousCorrelationValue: correlation})
	if err != nil {
		return err
	}
	if answer.CancellationResult != kmipkit.CancellationResultCanceled {
		return fmt.Errorf("not canceled: %v", answer.CancellationResult)
	}
	return nil
}
```

`correlation` is the `CorrelationValue` of the error of kind
`StatusPending` ([Poll](poll.md)).

## Advanced example

Cancels the creation of a named key and leaves nothing behind. Each of the
five results asks for something different, and when it was too late the key
is looked for and destroyed.

```go
func cancelCreate(ctx context.Context, client *kmipkit.Client, correlation []byte, name string) error {
	answer, err := client.Cancel(ctx, &kmipkit.CancelRequest{AsynchronousCorrelationValue: correlation})
	if err != nil {
		return err
	}
	switch answer.CancellationResult {
	case kmipkit.CancellationResultCanceled, kmipkit.CancellationResultFailed:
		return nil // it was stopped, or it had failed: no key was made
	case kmipkit.CancellationResultUnableToCancel:
		return errors.New("the server goes on with it: try again, or poll for the result")
	case kmipkit.CancellationResultCompleted, kmipkit.CancellationResultUnavailable:
		// Done already, or the server does not know: look for the key.
	}

	found, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithName(name)))
	if err != nil {
		return err
	}
	reason := kmipkit.RevocationReason{
		Code:    kmipkit.RevocationReasonCodeCessationOfOperation,
		Message: "its creation was canceled",
	}
	for _, key := range found.UniqueIdentifiers {
		if _, err := client.Retire(ctx, key, reason); err != nil {
			return fmt.Errorf("%v is still there: %w", key, err)
		}
	}
	return nil
}
```

The name has to be one that only this key has.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValue` | `[]byte` | **Required.** *Asynchronous Correlation Value* of the request to cancel. |

## The response

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValue` | `[]byte` | *Asynchronous Correlation Value* of the request. |
| `CancellationResult` | `CancellationResult` | *Cancellation Result*: whether it was cancelled. Values of `CancellationResult`. |

## What can go wrong

- **Looking only at whether the call failed**: the answer may be that it was not canceled.
- **What was half done**: after a cancel that did not arrive in time, the object may exist. Look for it.

## Related

[Poll](poll.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
