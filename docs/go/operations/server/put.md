# Put, sent by the server (Go)

<!-- generated: about -->

Part of the [Go guide](../../../go.md): [every operation](../../operations.md).

The server sends a key, a certificate or another object without being
asked: a new one, or one that takes the place of another (*Put
Function*). The client answers that it has it, with nothing else, or
refuses it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `PutRequest` |
| Response | `PutResponse` |

<!-- /generated -->

## Basic example

A handler that stores the object and then answers. Returning `nil` tells
the server that the client has it.

```go
func receive(client *kmipkit.Client, save func(id string, object *kmipkit.Item) error) error {
	_, err := client.Serve(&kmipkit.Handler{
		OnPut: func(put *kmipkit.PutRequest) *kmipkit.Refusal {
			defer put.Wipe() // save keeps its own copy
			if put.UniqueIdentifier.Kind != kmipkit.IDText { // an index, for example, has no text
				return &kmipkit.Refusal{
					Reason:  kmipkit.ResultReasonInvalidField,
					Message: "the identifier is not a text",
				}
			}
			if err := save(put.UniqueIdentifier.Text, put.Object); err != nil {
				return &kmipkit.Refusal{Message: "the object could not be stored"}
			}
			return nil
		},
	})
	return err
}
```

## Advanced example

A store of keys that takes nothing else, and that respects the *Put
Function*: an object that replaces another takes its place. Nothing is
answered before the key is stored.

```go
type keyStore struct {
	mu   sync.Mutex
	keys map[string]kmipkit.Secret
}

func (s *keyStore) onPut(put *kmipkit.PutRequest) *kmipkit.Refusal {
	defer put.Wipe()
	if put.Object.Tag != kmipkit.TagSymmetricKey {
		return &kmipkit.Refusal{
			Reason:  kmipkit.ResultReasonInvalidObjectType,
			Message: "only symmetric keys are taken here",
		}
	}
	if put.UniqueIdentifier.Kind != kmipkit.IDText || put.ReplacedUniqueIdentifier.Kind != kmipkit.IDText {
		return &kmipkit.Refusal{
			Reason:  kmipkit.ResultReasonInvalidField,
			Message: "an identifier is not a text",
		}
	}
	// A key that came wrapped has no Key Material in the clear.
	material, ok := put.Object.Find(kmipkit.TagKeyMaterial).AsBytes()
	if !ok {
		return &kmipkit.Refusal{
			Reason:  kmipkit.ResultReasonKeyFormatTypeNotSupported,
			Message: "only keys in the clear, as bytes",
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if put.PutFunction == kmipkit.PutFunctionReplace {
		// If it is not here, KMIP says to take the new one all the same.
		replaced := put.ReplacedUniqueIdentifier.Text
		s.keys[replaced].Wipe()
		delete(s.keys, replaced)
	}
	s.keys[put.UniqueIdentifier.Text] = append(kmipkit.Secret(nil), material...)
	return nil
}
```

It is used with `&kmipkit.Handler{OnPut: store.onPut}`. A program that has
to keep the keys after it stops writes them to disk, encrypted, before the
`return nil`.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | **Required.** *Unique Identifier* of the object. |
| `PutFunction` | `PutFunction` | **Required.** *Put Function*: whether the object is new or replaces another. Values of `PutFunction`. |
| `ReplacedUniqueIdentifier` | `ID` | *Replaced Unique Identifier* of the object this one replaces. If the client does not have that object, this one is new to it. |
| `Object` | `*Item` | **Required.** The object. An item whose tag is the type of the object. |
| `Attributes` | `*Attributes` | *Attributes* the server sends with the object. |

## What the client answers

No fields.

## What can go wrong

- **Answering before storing it**: the server understands that the client has the object. Store it first.
- **Replacing one that is not there**: KMIP says to take it as new.
- **It is key material from outside**: what arrives is trusted because of the certificate of who sends it. Never accept a server without one.

## Related

[Notify](../server/notify.md), [Get](../get.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
