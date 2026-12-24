# Put, sent by the server (C#)

<!-- generated: about -->

Part of the [C# guide](../../../csharp.md): [every operation](../../operations.md).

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

A handler that keeps the keys the server sends, in a dictionary of the program.
When the callback returns, the server is told that the client has the
object; nothing has to be written in the answer.

```csharp
static Handler Keeping(ConcurrentDictionary<string, byte[]> keys) =>
    new Handler().OnPut(put =>
    {
        Item? material = put.Object?.Find(Tag.KeyMaterial);
        if (material?.BytesValue is not byte[] bytes)
        {
            throw new KmipRefusal(ResultReason.InvalidObjectType, "only keys in the clear");
        }
        if (put.UniqueIdentifier is not { Kind: IdKind.Text, Text: { } id }) // an index, for example, has no text
        {
            throw new KmipRefusal(ResultReason.InvalidField, "the identifier is not a text");
        }
        keys[id] = bytes;
    });
```

Give the handler to a [listener](../../server-requests.md#running-a-listener)
or to [`client.Serve`](set-endpoint-role.md). Its callbacks may run on
several threads: use a thread-safe collection such as `ConcurrentDictionary`.

## Advanced example

A handler that accepts symmetric keys only, knows when one takes the place
of another, and stores each key before it answers. If the store fails, the
server is told so and can send the key again.

```csharp
static Handler Storing(IKeyStore store) =>
    new Handler().OnPut(put =>
    {
        if (put.Object?.Tag != Tag.SymmetricKey)
        {
            throw new KmipRefusal(ResultReason.InvalidObjectType, "this client takes symmetric keys only");
        }
        Item? material = put.Object.Find(Tag.KeyMaterial);
        if (material?.BytesValue is not byte[] bytes)
        {
            throw new KmipRefusal(ResultReason.KeyValueNotPresent, "there is no key in the clear");
        }
        Id? replaced = put.PutFunction == PutFunction.Replace ? put.ReplacedUniqueIdentifier : null;
        if (put.UniqueIdentifier is not { Kind: IdKind.Text, Text: { } id } || replaced is { Kind: not IdKind.Text })
        {
            throw new KmipRefusal(ResultReason.InvalidField, "an identifier is not a text");
        }
        try
        {
            store.Save(id, bytes);                              // first the new one
            if (replaced?.Text is string old && old != id)
            {
                store.Remove(old);                              // does nothing if it is not there
            }
        }
        catch (IOException)
        {
            throw new KmipRefusal(ResultReason.GeneralFailure, "the key could not be stored");
        }
    });

// Where the program keeps its keys.
interface IKeyStore
{
    void Save(string id, byte[] key);
    void Remove(string id);
}
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | **Required.** *Unique Identifier* of the object. |
| `PutFunction` | `uint` | **Required.** *Put Function*: whether the object is new or replaces another. Values of `PutFunction`. |
| `ReplacedUniqueIdentifier` | `Id?` | *Replaced Unique Identifier* of the object this one replaces. If the client does not have that object, this one is new to it. |
| `Object` | `Item?` | **Required.** The object. An item whose tag is the type of the object. |
| `Attributes` | `Attributes?` | *Attributes* the server sends with the object. |

## What the client answers

No fields.

## What can go wrong

- **Answering before storing it**: the server understands that the client has the object. Store it first.
- **Replacing one that is not there**: KMIP says to take it as new.
- **It is key material from outside**: what arrives is trusted because of the certificate of who sends it. Never accept a server without one.

## Related

[Notify](../server/notify.md), [Get](../get.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
