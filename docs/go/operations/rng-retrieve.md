# RNG Retrieve (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

Random data from the server's generator. To make a key, use *Create*:
it does not leave the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.RNGRetrieve` |
| Request | `RNGRetrieveRequest` |
| Response | `RNGRetrieveResponse` |

<!-- /generated -->

## Basic example

Asks for 32 random bytes.

```go
func randomBytes(ctx context.Context, client *kmipkit.Client) (kmipkit.Secret, error) {
	random, err := client.RNGRetrieve(ctx, &kmipkit.RNGRetrieveRequest{DataLength: 32})
	if err != nil {
		return nil, err
	}
	if len(random.Data) != 32 { // a server may give fewer
		return nil, fmt.Errorf("only %d bytes", len(random.Data))
	}
	return random.Data, nil
}
```

## Advanced example

More bytes than a server gives at once, asked for in blocks. The server may
return fewer than the request says, so the loop counts what arrived.

```go
func manyRandomBytes(ctx context.Context, client *kmipkit.Client, total int) (kmipkit.Secret, error) {
	const block = 1024
	result := make(kmipkit.Secret, 0, total)
	for len(result) < total {
		random, err := client.RNGRetrieve(ctx, &kmipkit.RNGRetrieveRequest{
			DataLength: int32(min(block, total-len(result))),
		})
		if err != nil {
			result.Wipe()
			return nil, fmt.Errorf("after %d bytes: %w", len(result), err)
		}
		if len(random.Data) == 0 {
			result.Wipe()
			return nil, errors.New("the server gave no bytes")
		}
		// Never more than was asked for.
		result = append(result, random.Data[:min(len(random.Data), total-len(result))]...)
		random.Wipe()
	}
	return result, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `DataLength` | `int32` | **Required.** *Data Length*: how many bytes. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Data` | `Secret` | *Data*: the random bytes. |

## What can go wrong

- **The length is in bytes**, not in bits.

## Related

[RNG Seed](rng-seed.md), [Create](create.md).

<!-- /generated -->
