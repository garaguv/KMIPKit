# Ping (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

It does nothing else, and a server may leave it out of its log. It is
new in KMIP 2.1; in 2.0, *Query* or *Discover Versions* do as well.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.Ping` |
| Request | `PingRequest` |
| Response | `PingResponse` |

<!-- /generated -->

## Basic example

Asks the server whether it answers.

```go
func ping(ctx context.Context, client *kmipkit.Client) error {
	if _, err := client.Ping(ctx, &kmipkit.PingRequest{}); err != nil {
		return err
	}
	fmt.Println("the server answers")
	return nil
}
```

## Advanced example

A health check for a monitor. It waits two seconds at most, and tells a
server that does not answer from one that answers with an error: the
second is running, and needs another kind of attention. The time limit is
of this call only, so the check uses the program's connection.

```go
// health is "up", "down" or "failing".
func health(ctx context.Context, client *kmipkit.Client) (status string, err error) {
	err = client.SendWith(ctx, &kmipkit.PingRequest{}, new(kmipkit.PingResponse),
		&kmipkit.CallOptions{ExchangeTimeout: 2 * time.Second})
	return classify(err), err
}

func classify(err error) string {
	switch {
	case err == nil:
		return "up"
	case errors.Is(err, kmipkit.ErrServer):
		return "failing" // it answered, with an error
	case errors.Is(err, kmipkit.StatusTimeout), errors.Is(err, kmipkit.StatusConnection):
		return "down"
	default:
		// A certificate that expired, a wrong option, KMIP 2.0: the fault
		// may be at this end.
		return "failing"
	}
}
```

The limit covers sending the request and reading the answer. Opening a lost
connection again has the limits of the connection (`ConnectTimeout`). A
client over a transport of the program's own (`ClientOver`) limits one
exchange only if it has `LimitNextExchange`: without it the call fails before
anything is sent.

<!-- generated: reference -->

## The request

No fields.

## The response

No fields.

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It proves little**: that the server answers says nothing of what this client may do with a key.

## Related

[Query](query.md), [Discover Versions](discover-versions.md).

<!-- /generated -->
