# Set Endpoint Role (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

After it, the server sends requests on the same connection and the
client answers them, which lets a server reach a client that nobody can
connect to. The library sends it when a program asks to serve on its
connection, and goes on to answer: a program hardly ever sends it itself.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.SetEndpointRole` |
| Request | `SetEndpointRoleRequest` |
| Response | `SetEndpointRoleResponse` |

<!-- /generated -->

## Basic example

Lets the server send requests on this connection. `client.Serve` sends *Set
Endpoint Role* and then answers with the handler, until the server ends its
turn.

```go
func serveHere(client *kmipkit.Client) error {
	handler := &kmipkit.Handler{
		OnNotify: func(notification *kmipkit.NotifyRequest) *kmipkit.Refusal {
			fmt.Println("changed:", notification.UniqueIdentifier)
			return nil
		},
	}
	end, err := client.Serve(handler) // returns when the turn ends
	if err != nil {
		return err
	}
	fmt.Println("the server ended it:", end)
	return nil
}
```

## Advanced example

A program behind a firewall that always wants to hear from the server. The
turn of the server ends in two ways: it gives the roles back, and the same
client can send again; or it closes the connection, and the program has to
connect once more. The loop does both until the context ends. It waits for the
server for as long as it takes: with the default `Timeout`, `Serve` would fail
after 30 seconds without a request.

```go
func listenForever(
	ctx context.Context, options kmipkit.Options, handler *kmipkit.Handler, between func(*kmipkit.Client) error,
) error {
	options.Timeout = -1 // a request may take days to come
	for ctx.Err() == nil {
		client, err := kmipkit.Connect(&options)
		if err != nil {
			return err
		}
		for {
			var end kmipkit.ServeEnd
			end, err = client.Serve(handler)
			if err != nil || end != kmipkit.ServeEndRolesRestored {
				break // closed, or failed
			}
			// The connection is ours again: send what is pending, and
			// then give the turn back.
			if err = between(client); err != nil {
				break
			}
		}
		client.Close()
		if errors.Is(err, kmipkit.ErrServer) {
			return err // refused: trying again would give the same
		}
		if err != nil {
			log.Print("connecting again: ", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
	return ctx.Err()
}
```

`client.Serve` takes no context: while it waits for the server, the end of
the context is not seen. Run it in a goroutine of its own.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `EndpointRole` | `EndpointRole` | **Required.** *Endpoint Role* the receiver should take. Values of `EndpointRole`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `EndpointRole` | `EndpointRole` | *Endpoint Role* the receiver took. Values of `EndpointRole`. |

## What can go wrong

- **The connection has to stay open**: with one connection for each request there is nobody to ask.
- **Nothing else can be sent meanwhile**: until the roles are exchanged back, this end only answers.
- **Not every server has it**: of the servers tested, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 do; Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco ESKM 8.54.9 refuse it, and PyKMIP 0.11.0 cannot read it.

## Related

[Put](server/put.md), [Notify](server/notify.md), [Query](query.md).

<!-- /generated -->
