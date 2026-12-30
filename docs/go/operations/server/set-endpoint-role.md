# Set Endpoint Role, sent by the server (Go)

<!-- generated: about -->

Part of the [Go guide](../../../go.md): [every operation](../../operations.md).

On a connection where the roles were exchanged, the server ends its turn
with this operation. The library answers it, stops serving and tells the
program, which can send requests again. From 1.7.0 on a handler can refuse,
and then the role is the one it was: if this is the only request of the
message, the library goes on serving.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

Serves on the client's own connection, and goes on as a client when the
server gives the roles back.

```go
func serveThenAsk(ctx context.Context, client *kmipkit.Client, handler *kmipkit.Handler) error {
	end, err := client.Serve(handler)
	if err != nil {
		return err
	}
	if end != kmipkit.ServeEndRolesRestored {
		return errors.New("the server closed the connection")
	}
	// The connection is the client's again.
	found, err := client.Locate(ctx, kmipkit.NewLocateRequest())
	if err != nil {
		return err
	}
	fmt.Println("objects:", len(found.UniqueIdentifiers))
	return nil
}
```

## Advanced example

A program that has to go on as a client however the server ends its turn.
If the roles came back, it uses the same connection; if the server closed
it, it opens another. In both cases the caller gets a client that can send.

```go
// serveOnce takes over client: use only the one it returns.
func serveOnce(
	client *kmipkit.Client, options kmipkit.Options, handler *kmipkit.Handler,
) (*kmipkit.Client, error) {
	end, err := client.Serve(handler)
	if errors.Is(err, kmipkit.ErrServer) {
		// The server did not take the role: nothing was exchanged.
		return client, err
	}
	if err == nil && end == kmipkit.ServeEndRolesRestored {
		return client, nil
	}
	// Closed by the server, or the connection failed halfway: it is of no
	// use any more.
	client.Close()
	if err != nil {
		log.Print("serving ended with an error: ", err)
	}
	return kmipkit.Connect(&options)
}
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `EndpointRole` | `EndpointRole` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `EndpointRole` | `EndpointRole` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The server closes the connection instead**: the program is told that too, and it is another ending. Connect again.
- **On a connection the server opened** there is no role to give back: the client only answers there.

## Related

[Put](../server/put.md), [Notify](../server/notify.md).

<!-- /generated -->
