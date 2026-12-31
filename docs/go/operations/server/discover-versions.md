# Discover Versions, sent by the server (Go)

<!-- generated: about -->

Part of the [Go guide](../../../go.md): [every operation](../../operations.md).

The library answers by itself with 3.0, 2.1 and 2.0, or with those of
the server's list that it has. There is nothing to write in the program,
unless it wants to say fewer: from 2.0.0 on a handler can answer.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

There is nothing to write: the library answers this one by itself, unless the
`Handler` has
[`OnDiscoverVersions`](../../server-requests.md#answering-discover-versions-and-set-endpoint-role).

```go
func answerVersions(client *kmipkit.Client) error {
	end, err := client.Serve(&kmipkit.Handler{}) // 3.0, 2.1 and 2.0
	if err != nil {
		return err
	}
	fmt.Println("ended:", end)
	return nil
}
```

## Advanced example

Shows the answer without a server, for a test: `kmipkit.Respond` gives what
a handler would answer to a message, and a client over it plays the server
that asks.

```go
type loopback struct{ handler *kmipkit.Handler }

// Exchange is what kmipkit.ClientOver needs of a transport.
func (l loopback) Exchange(request []byte) ([]byte, error) {
	reply, _, err := kmipkit.Respond(l.handler, request)
	return reply, err
}

func printAnsweredVersions(ctx context.Context) error {
	server, err := kmipkit.ClientOver(loopback{&kmipkit.Handler{}}, kmipkit.Version21)
	if err != nil {
		return err
	}
	defer server.Close()
	answer, err := server.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	if err != nil {
		return err
	}
	fmt.Println(answer.Versions()) // [3.0 2.1 2.0]
	return nil
}
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `ProtocolVersions` | `[]*Item` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `TagProtocolVersion`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `ProtocolVersions` | `[]*Item` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `TagProtocolVersion`. |

## What can go wrong

- **No version in common**: the answer is an empty list, and the server has nothing to go on with.
- **A handler that answers another version**, which the library does not speak or the server did not list: the server is told *General Failure*.

## Related

[Query](../query.md), [Put](../server/put.md).

<!-- /generated -->
