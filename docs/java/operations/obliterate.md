# Obliterate (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

Where *Destroy* leaves the attributes as a record, this removes them
too: the server then answers *Object Not Found* to that identifier, and
another object may use it. It is new in KMIP 3.0.

> [!WARNING]
> **It cannot be undone, and leaves no record** of the object: what only that
> key could decrypt is lost.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.obliterate` |
| Request | `ObliterateRequest` |
| Response | `ObliterateResponse` |

<!-- /generated -->

## Basic example

Removes an object and all its attributes from the server.

```java
client.obliterate(new ObliterateRequest().uniqueIdentifier(key));
System.out.println(key + " is gone");
```

The answer has no fields: if there is no exception, it is done.

## Advanced example

Destroys a key, removes what was left of it, and checks that the server does
not know it any more. For data that must leave no trace, the attributes
included.

```java
static void removeCompletely(Client client, String key) {
    client.retire(key, Structures.revocationReason(
        RevocationReasonCode.CESSATION_OF_OPERATION, "the customer asked for it")).send();
    client.obliterate(new ObliterateRequest().uniqueIdentifier(key));

    try {
        client.getAttributes(key).attribute(Tag.STATE).send();
    } catch (KmipServerException refused) {
        int reason = refused.resultReason();
        if (reason == ResultReason.OBJECT_NOT_FOUND || reason == ResultReason.ITEM_NOT_FOUND) {
            System.out.println("the server does not know " + key);
            return;
        }
        throw refused;
    }
    throw new IllegalStateException("the server still has " + key);
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | **Required.** *Unique Identifier* of the object to obliterate. |

## The response

No fields.

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: KMIP asks for a special permission, and Utimaco ESKM 8.54.9 denies the operation.

## Related

[Destroy](destroy.md), [Deactivate](deactivate.md).

<!-- /generated -->
