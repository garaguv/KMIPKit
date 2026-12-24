# Notify, sent by the server (Java)

<!-- generated: about -->

Part of the [Java guide](../../../java.md): [every operation](../../operations.md).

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

A handler that prints what changed in an object, and what was deleted.

```java
Handler printing = new Handler().onNotify(notification -> {
    System.out.println("changes in " + notification.uniqueIdentifier().text());
    if (notification.attributes() != null) {
        for (Item attribute : notification.attributes()) {
            System.out.println("  now " + attribute);
        }
    }
    if (notification.deletedAttributes() != null) {
        for (Item deleted : notification.deletedAttributes()) {
            System.out.println("  deleted " + deleted);
        }
    }
});
```

`printing` goes to a [listener](../../server-requests.md#running-a-listener)
or to [`client.serve`](set-endpoint-role.md).

## Advanced example

A program that keeps copies of its keys. When the server says that a key
changed, the handler only forgets the copy. The next time the key is needed,
the program reads it again.

```java
static final class KeyCache {
    private final java.util.Map<String, byte[]> copies = new java.util.concurrent.ConcurrentHashMap<>();

    /** For the listener: it runs in the thread that serves. */
    Handler handler() {
        return new Handler().onNotify(notification -> {
            if (notification.uniqueIdentifier() == null) {
                throw new KmipRefusal(ResultReason.INVALID_FIELD, "which object?");
            }
            copies.remove(notification.uniqueIdentifier().text());
        });
    }

    /** For the rest of the program, with a client of its own. */
    byte[] key(Client client, String id) {
        byte[] copy = copies.get(id);
        if (copy == null) {
            copy = client.keyBytes(client.get(id).send().object());
            copies.put(id, copy);
        }
        return copy;
    }
}
```

The handler does not call the server: the connection it runs on is busy with
the notification. A notification may be lost while nobody listens, so a copy
should also have an end ([Obtain Lease](../obtain-lease.md#advanced-example)).

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | **Required.** *Unique Identifier* of the object. |
| `attributes` | `Attributes` | *Attributes* that changed, with their new values; the *Last Change Date* is among them. |
| `deletedAttributes` | `List<Item>` | *Attribute Reference*, once for each attribute that was deleted. Items with tag `Tag.ATTRIBUTE_REFERENCE`. |

## What the client answers

No fields.

## What can go wrong

- **It does not bring the object**: if the key changed, read it with *Get*.
- **One may be lost** while the client is not listening: do not count on having seen them all.

## Related

[Put](../server/put.md), [Get Attributes](../get-attributes.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
