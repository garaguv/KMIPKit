# Activate (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

Moves an object from the state Pre-Active to Active, with its
*Activation Date* now. Only an Active key encrypts, signs or derives.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Activate` |
| Request | `ActivateRequest` |
| Response | `ActivateResponse` |

<!-- /generated -->

## Basic example

Puts a key in use.

```go
func activateKey(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	activated, err := client.Activate(ctx, kmipkit.NewActivateRequest(key))
	if err != nil {
		return err
	}
	fmt.Println("active:", activated.UniqueIdentifier)
	return nil
}
```

## Advanced example

Makes a key and activates it in one message. It saves a round trip, and if
the program stops or the connection fails in between, no key is left
Pre-Active on the server.

```go
func createActive(ctx context.Context, client *kmipkit.Client, name string) (kmipkit.ID, error) {
	batch := client.NewBatch()
	var created kmipkit.CreateResponse
	create, err := batch.Add(kmipkit.NewAESKeyRequest(256,
		kmipkit.WithName(name),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)), &created)
	if err != nil {
		return kmipkit.ID{}, err
	}
	// The object of the request before: the key just made.
	activate, err := batch.Add(kmipkit.NewActivateRequest(
		kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)), nil)
	if err != nil {
		return kmipkit.ID{}, err
	}

	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		return kmipkit.ID{}, err
	}
	if err := results.Err(create); err != nil {
		return kmipkit.ID{}, err
	}
	key := created.UniqueIdentifier
	if err := results.Err(activate); err != nil {
		// The key was made, and is of no use: do not leave it there.
		_, destroyErr := client.Destroy(ctx, kmipkit.NewDestroyRequest(key))
		return kmipkit.ID{}, errors.Join(fmt.Errorf("activate %v: %w", key, err), destroyErr)
	}
	return key, nil
}
```

A key pair is two objects: send one *Activate* for each key.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to activate. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |

## What can go wrong

- **It is not Pre-Active**: an object is activated once, and KMIP allows it only in that state.
- **A pair is two objects**: the private and the public key are activated each on its own.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Revoke](revoke.md), [Destroy](destroy.md).

<!-- /generated -->
