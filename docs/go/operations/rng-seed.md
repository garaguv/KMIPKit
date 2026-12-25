# RNG Seed (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The answer says how many bytes were used. A server may ignore the seed
and answer zero, which is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.RNGSeed` |
| Request | `RNGSeedRequest` |
| Response | `RNGSeedResponse` |

<!-- /generated -->

## Basic example

Gives the server random data of the program's own, and reads how much it
used.

```go
func seed(ctx context.Context, client *kmipkit.Client, entropy kmipkit.Secret) error {
	seeded, err := client.RNGSeed(ctx, &kmipkit.RNGSeedRequest{Data: entropy})
	if err != nil {
		return err
	}
	fmt.Println("bytes used:", seeded.DataLength)
	return nil
}
```

## Advanced example

Adds the output of a hardware generator to that of the server, and then
asks for random bytes. A server that takes no seed still gives good random
data, so zero bytes used, or an operation it does not have, do not stop the
program.

```go
func seedAndRetrieve(ctx context.Context, client *kmipkit.Client, generator io.Reader) (kmipkit.Secret, error) {
	entropy := make(kmipkit.Secret, 48)
	defer entropy.Wipe()
	if _, err := io.ReadFull(generator, entropy); err != nil {
		return nil, err
	}

	seeded, err := client.RNGSeed(ctx, &kmipkit.RNGSeedRequest{Data: entropy})
	var failure *kmipkit.Error
	switch {
	case err == nil && seeded.DataLength == 0:
		log.Print("the server did not use the seed")
	case err == nil:
		log.Printf("the server used %d bytes of the seed", seeded.DataLength)
	case errors.As(err, &failure) && (failure.ResultReason == kmipkit.ResultReasonOperationNotSupported ||
		failure.ResultReason == kmipkit.ResultReasonPermissionDenied):
		log.Printf("the server does not take seeds: %v", err)
	default:
		return nil, err
	}

	random, err := client.RNGRetrieve(ctx, &kmipkit.RNGRetrieveRequest{DataLength: 32})
	if err != nil {
		return nil, err
	}
	return random.Data, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Data` | `Secret` | **Required.** *Data*: the seed material. |

## The response

| Field | Type | What it is |
|---|---|---|
| `DataLength` | `int32` | *Data Length*: how many bytes of it the server used. |

## What can go wrong

- **Zero bytes used**: the server does not take seeds from clients.

## Related

[RNG Retrieve](rng-retrieve.md).

<!-- /generated -->
