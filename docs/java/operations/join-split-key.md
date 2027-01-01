# Join Split Key (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The request has the identifiers of the parts, at least as many as the
*Split Key Threshold*, and the type of the object they make. The server
rebuilds it, stores it as a new object and answers with its identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.joinSplitKey` |
| Request | `JoinSplitKeyRequest` |
| Response | `JoinSplitKeyResponse` |

<!-- /generated -->

## Basic example

Makes the AES key again from its three parts. The server stores the result
as a new object.

```java
static Id join(Client client, List<Id> parts) {
    return client.send(new JoinSplitKeyRequest()
        .objectType(ObjectType.SYMMETRIC_KEY)
        .uniqueIdentifiers(parts)
        .attributes(new Attributes()
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)))
        .uniqueIdentifier();
}
```

## Advanced example

Makes a secret again, for example the password of an emergency account, from
enough of its parts. The result has a name, and the parts are destroyed
because the secret is whole again.

```java
static Id recoverSecret(Client client, List<Id> parts) {
    Id secret = client.send(new JoinSplitKeyRequest()
        .objectType(ObjectType.SECRET_DATA)
        .secretDataType(SecretDataType.PASSWORD)
        .uniqueIdentifiers(parts)
        .attributes(new Attributes().addName("emergency-password")))
        .uniqueIdentifier();

    // Only once it can be read: without the parts there is no other way back.
    byte[] value = client.keyBytes(client.get(secret).send().object());
    if (value.length == 0) {
        throw new IllegalStateException("the secret came back empty: the parts are kept");
    }
    Arrays.fill(value, (byte) 0);

    Item reason = Structures.revocationReason(
        RevocationReasonCode.CESSATION_OF_OPERATION, "joined as " + secret.text());
    for (Id part : parts) {
        client.retire(part.text(), reason).send();
    }
    return secret;
}
```

Give all the parts there are, not only the ones that were joined, if none of
them must remain.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `objectType` | `int` | **Required.** *Object Type* to create from the parts. Values of `ObjectType`. |
| `uniqueIdentifiers` | `List<Id>` | *Unique Identifier* of each part to join; at least the threshold. |
| `secretDataType` | `int` | *Secret Data Type*, when the parts form secret data. Values of `SecretDataType`; 0 if absent. |
| `attributes` | `Attributes` | *Attributes* of the new object. |
| `protectionStorageMasks` | `List<Integer>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **Not enough parts**: fewer than the threshold.
- **Parts of different keys**: they are combined only with those made together.
- **The parts have to be on the server**: one that is kept elsewhere is stored first with *Register*.

## Related

[Create Split Key](create-split-key.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
