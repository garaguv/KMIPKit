# Put, sent by the server (Java)

<!-- generated: about -->

Part of the [Java guide](../../../java.md): [every operation](../../operations.md).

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

A handler that keeps the keys the server sends, in a map of the program.
When the function returns, the server is told that the client has the
object; nothing has to be written in the answer.

```java
static Handler keeping(java.util.Map<String, byte[]> keys) {
    return new Handler().onPut(put -> {
        Item material = put.object().find(Tag.KEY_MATERIAL);
        if (material == null || material.bytesValue() == null) {
            throw new KmipRefusal(ResultReason.INVALID_OBJECT_TYPE, "only keys in the clear");
        }
        if (put.uniqueIdentifier().kind() != IdKind.TEXT) {     // an index, for example, has no text
            throw new KmipRefusal(ResultReason.INVALID_FIELD, "the identifier is not a text");
        }
        keys.put(put.uniqueIdentifier().text(), material.bytesValue());
    });
}
```

Give the handler to a [listener](../../server-requests.md#running-a-listener)
or to [`client.serve`](set-endpoint-role.md). Its functions may run in
several threads: use a map made for that, such as `ConcurrentHashMap`.

## Advanced example

A handler that accepts symmetric keys only, knows when one takes the place
of another, and stores each key before it answers. If the store fails, the
server is told so and can send the key again.

```java
static Handler storing(KeyStore store) {
    return new Handler().onPut(put -> {
        if (put.object().tag() != Tag.SYMMETRIC_KEY) {
            throw new KmipRefusal(ResultReason.INVALID_OBJECT_TYPE, "this client takes symmetric keys only");
        }
        Item material = put.object().find(Tag.KEY_MATERIAL);
        if (material == null || material.bytesValue() == null) {
            throw new KmipRefusal(ResultReason.KEY_VALUE_NOT_PRESENT, "there is no key in the clear");
        }
        Id replaced = put.putFunction() == PutFunction.REPLACE ? put.replacedUniqueIdentifier() : null;
        if (put.uniqueIdentifier().kind() != IdKind.TEXT || (replaced != null && replaced.kind() != IdKind.TEXT)) {
            throw new KmipRefusal(ResultReason.INVALID_FIELD, "an identifier is not a text");
        }
        String id = put.uniqueIdentifier().text();
        try {
            store.save(id, material.bytesValue());             // first the new one
            if (replaced != null && !replaced.text().equals(id)) {
                store.remove(replaced.text());                 // does nothing if it is not there
            }
        } catch (java.io.IOException failure) {
            throw new KmipRefusal(ResultReason.GENERAL_FAILURE, "the key could not be stored");
        }
    });
}

/** Where the program keeps its keys. */
interface KeyStore {
    void save(String id, byte[] key) throws java.io.IOException;

    void remove(String id) throws java.io.IOException;
}
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | **Required.** *Unique Identifier* of the object. |
| `putFunction` | `int` | **Required.** *Put Function*: whether the object is new or replaces another. Values of `PutFunction`. |
| `replacedUniqueIdentifier` | `Id` | *Replaced Unique Identifier* of the object this one replaces. If the client does not have that object, this one is new to it. |
| `object` | `Item` | **Required.** The object. An item whose tag is the type of the object. |
| `attributes` | `Attributes` | *Attributes* the server sends with the object. |

## What the client answers

No fields.

## What can go wrong

- **Answering before storing it**: the server understands that the client has the object. Store it first.
- **Replacing one that is not there**: KMIP says to take it as new.
- **It is key material from outside**: what arrives is trusted because of the certificate of who sends it. Never accept a server without one.

## Related

[Notify](../server/notify.md), [Get](../get.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
