# Query Asynchronous Requests (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

With nothing in the request, all of this client's; with correlation
values or operations, those alone. Each comes with its state. It finds
again the requests of a program that was stopped. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.QueryAsynchronousRequests` |
| Request | `QueryAsynchronousRequestsRequest` |
| Response | `QueryAsynchronousRequestsResponse` |

<!-- /generated -->

## Basic example

Lists the requests of this client that the server keeps.

```go
func listPending(ctx context.Context, client *kmipkit.Client) error {
	list, err := client.QueryAsynchronousRequests(ctx, &kmipkit.QueryAsynchronousRequestsRequest{})
	if err != nil {
		return err
	}
	for _, request := range list.AsynchronousRequests {
		operation, _ := request.Child(kmipkit.TagOperation).AsEnumeration()
		stage, _ := request.Child(kmipkit.TagProcessingStage).AsEnumeration()
		fmt.Println(kmipkit.Operation(operation), kmipkit.ProcessingStage(stage))
	}
	return nil
}
```

## Advanced example

After a restart, the program has the correlation values it wrote to disk,
and asks for those alone. It learns which can be collected with *Poll*,
which are still being done, and which the server no longer knows.

```go
func afterRestart(
	ctx context.Context, client *kmipkit.Client, saved [][]byte,
) (ready, running, lost [][]byte, err error) {
	if len(saved) == 0 {
		return nil, nil, nil, nil // no values would mean all of them
	}
	values := kmipkit.Structure(kmipkit.TagAsynchronousCorrelationValues)
	for _, value := range saved {
		values.Add(kmipkit.Bytes(kmipkit.TagAsynchronousCorrelationValue, value))
	}
	list, err := client.QueryAsynchronousRequests(ctx,
		&kmipkit.QueryAsynchronousRequestsRequest{AsynchronousCorrelationValues: values})
	if err != nil {
		return nil, nil, nil, err
	}

	stages := map[string]kmipkit.ProcessingStage{}
	for _, request := range list.AsynchronousRequests {
		value, _ := request.Child(kmipkit.TagAsynchronousCorrelationValue).AsBytes()
		stage, _ := request.Child(kmipkit.TagProcessingStage).AsEnumeration()
		stages[string(value)] = kmipkit.ProcessingStage(stage)
	}
	for _, value := range saved {
		switch stage, known := stages[string(value)]; {
		case !known:
			lost = append(lost, value)
		case stage == kmipkit.ProcessingStageCompleted:
			ready = append(ready, value)
		default:
			running = append(running, value)
		}
	}
	return ready, running, lost, nil
}
```

To ask by operation instead, fill `Operations` with a
`kmipkit.Structure(kmipkit.TagOperations, ...)` of *Operation* items.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValues` | `*Item` | *Asynchronous Correlation Values*: only these requests. An item with tag `TagAsynchronousCorrelationValues`. |
| `Operations` | `*Item` | *Operations*: only the requests of these operations. An item with tag `TagOperations`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `AsynchronousRequests` | `[]*Item` | *Asynchronous Request*, once for each request that matches. Items with tag `TagAsynchronousRequest`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty list**: every result was collected, or the server does not keep them.

## Related

[Poll](poll.md), [Process](process.md), [Cancel](cancel.md).

<!-- /generated -->
