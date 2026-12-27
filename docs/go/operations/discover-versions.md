# Discover Versions (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The answer has them from the one it prefers to the one it likes least.
The library sends it by itself when it connects without a version fixed,
to choose one; a program needs it only to show them.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.DiscoverVersions` |
| Request | `DiscoverVersionsRequest` |
| Response | `DiscoverVersionsResponse` |

<!-- /generated -->

## Basic example

Prints the versions of KMIP the server has, the one it prefers first.

```go
func printVersions(ctx context.Context, client *kmipkit.Client) error {
	discovered, err := client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	if err != nil {
		return err
	}
	for _, version := range discovered.Versions() {
		fmt.Println(version) // 2.1
	}
	return nil
}
```

## Advanced example

A program that was tested with KMIP 3.0 and 2.1 only, and wants the first of
those two that the server has. The answer follows the order of the server,
so the program looks for its own.

```go
func firstInCommon(ctx context.Context, client *kmipkit.Client) (kmipkit.Version, error) {
	accepted := []struct {
		version      kmipkit.Version
		major, minor int32
	}{{kmipkit.Version30, 3, 0}, {kmipkit.Version21, 2, 1}} // the best first
	request := &kmipkit.DiscoverVersionsRequest{}
	for _, a := range accepted {
		request.ProtocolVersions = append(request.ProtocolVersions,
			kmipkit.Structure(kmipkit.TagProtocolVersion,
				kmipkit.Integer(kmipkit.TagProtocolVersionMajor, a.major),
				kmipkit.Integer(kmipkit.TagProtocolVersionMinor, a.minor)))
	}
	discovered, err := client.DiscoverVersions(ctx, request)
	if err != nil {
		return 0, err
	}
	for _, a := range accepted {
		for _, offered := range discovered.Versions() {
			if offered == a.version {
				return offered, nil
			}
		}
	}
	return 0, errors.New("the server has neither KMIP 3.0 nor 2.1")
}
```

To connect with that version, put it alone in `Options.Versions`. With the whole
list there, the library agrees on one of them when it connects, but on the first
of the server's list, not of yours.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ProtocolVersions` | `[]*Item` | *Protocol Version*: the versions the sender supports, the preferred one first. If empty, the receiver answers with all of its own. Items with tag `TagProtocolVersion`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ProtocolVersions` | `[]*Item` | *Protocol Version*: the versions the receiver supports among those asked for, its preferred one first. Items with tag `TagProtocolVersion`. |

## What can go wrong

- **An empty list**: the server has none of the versions the request named.

## Related

[Query](query.md), [Ping](ping.md).

<!-- /generated -->
