# Notify, sent by the server (Go)

<!-- generated: about -->

Part of the [Go guide](../../../go.md): [every operation](../../operations.md).

For a client that keeps a copy of what the server has: the notification
has the identifier of the object, the attributes that changed, with
their new values, and those that were deleted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `NotifyRequest` |
| Response | `NotifyResponse` |

<!-- /generated -->

## Basic example

A handler that prints what changed.

```go
func printChanges(notification *kmipkit.NotifyRequest) *kmipkit.Refusal {
	fmt.Println("object:", notification.UniqueIdentifier)
	for n := range notification.Attributes.Len() {
		fmt.Println(notification.Attributes.At(n)) // its name and its value
	}
	for _, reference := range notification.DeletedAttributes {
		if tag, ok := reference.AsEnumeration(); ok {
			fmt.Println("deleted:", kmipkit.Tag(tag))
		}
	}
	return nil // received
}

func serveChanges(client *kmipkit.Client) error {
	_, err := client.Serve(&kmipkit.Handler{OnNotify: printChanges})
	return err
}
```

## Advanced example

Keeps a cache of keys up to date. The handler only drops the copy: it runs
while the server waits for the answer, and the client it runs on cannot
send a request meanwhile. The key is read again when it is next needed,
with another client.

```go
type keyCache struct {
	mu   sync.Mutex
	keys map[string]kmipkit.Secret
	read *kmipkit.Client // not the one that serves
}

func (c *keyCache) onNotify(notification *kmipkit.NotifyRequest) *kmipkit.Refusal {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := notification.UniqueIdentifier.Text
	c.keys[id].Wipe()
	delete(c.keys, id)
	return nil
}

// key is a copy for the caller, who erases it with Wipe.
func (c *keyCache) key(ctx context.Context, id string) (kmipkit.Secret, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.keys[id]; !ok {
		got, err := c.read.Get(ctx, kmipkit.NewGetRequest(kmipkit.TextID(id)))
		if err != nil {
			return nil, err // a key that was destroyed, for example
		}
		defer got.Wipe()
		material, err := kmipkit.ObjectKeyBytes(got.Object, c.read.Version())
		if err != nil {
			return nil, err
		}
		c.keys[id] = material
	}
	return append(kmipkit.Secret(nil), c.keys[id]...), nil
}
```

A notification may be lost while nobody listens: after connecting again,
empty the cache.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | **Required.** *Unique Identifier* of the object. |
| `Attributes` | `*Attributes` | *Attributes* that changed, with their new values; the *Last Change Date* is among them. |
| `DeletedAttributes` | `[]*Item` | *Attribute Reference*, once for each attribute that was deleted. Items with tag `TagAttributeReference`. |

## What the client answers

No fields.

## What can go wrong

- **It does not bring the object**: if the key changed, read it with *Get*.
- **One may be lost** while the client is not listening: do not count on having seen them all.

## Related

[Put](../server/put.md), [Get Attributes](../get-attributes.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
