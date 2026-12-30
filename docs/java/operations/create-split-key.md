# Create Split Key (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The server makes a key and splits it into parts, each an object of its
own, of which a number (the *Split Key Threshold*) rebuilds it. If the
request names a key, that key is split instead.

It is for keys nobody should be able to use alone: each part is given to
a different person or server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.createSplitKey` |
| Request | `CreateSplitKeyRequest` |
| Response | `CreateSplitKeyResponse` |

<!-- /generated -->

## Basic example

A new AES-256 key in three parts. With the method XOR all the parts are
needed to have the key again, so the threshold is three too.

```java
CreateSplitKeyResponse split = client.createSplitKey(new CreateSplitKeyRequest()
    .objectType(ObjectType.SPLIT_KEY)
    .splitKeyParts(3)
    .splitKeyThreshold(3)
    .splitKeyMethod(SplitKeyMethod.XOR)
    .attributes(new Attributes()
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)));
for (Id part : split.uniqueIdentifiers()) {
    System.out.println("part " + part.text());
}
```

## Advanced example

Splits a key the server already has so that any two of three people can
rebuild it: one part may be lost, and one person alone can do nothing. This
needs a method of polynomials; XOR always needs every part.

```java
CreateSplitKeyResponse shares = client.createSplitKey(new CreateSplitKeyRequest()
    .objectType(ObjectType.SPLIT_KEY)
    .uniqueIdentifier(key)                        // the key to split
    .splitKeyParts(3)
    .splitKeyThreshold(2)
    .splitKeyMethod(SplitKeyMethod.POLYNOMIAL_SHARING_GF_2_8));

List<String> people = List.of("ana", "luis", "marta");
for (int i = 0; i < people.size(); i++) {
    Id share = shares.uniqueIdentifiers().get(i);
    client.setAttribute(share, Item.text(Tag.CONTACT_INFORMATION, people.get(i))).send();

    // Each part says which one it is and how many rebuild the key.
    Item part = client.get(share).send().object();
    System.out.println(people.get(i) + ": " + share.text()
        + ", part " + part.child(Tag.KEY_PART_IDENTIFIER).integerValue()
        + ", any " + part.child(Tag.SPLIT_KEY_THRESHOLD).integerValue() + " are enough");
}
```

The key that was split is still whole in the server.
[Destroy](destroy.md) it if only the parts must remain.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `objectType` | `int` | **Required.** *Object Type* to create: a split key. Values of `ObjectType`. |
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key to split; a new key is generated if absent. |
| `splitKeyParts` | `int` | **Required.** *Split Key Parts*: how many parts. |
| `splitKeyThreshold` | `int` | **Required.** *Split Key Threshold*: how many parts rebuild the key. |
| `splitKeyMethod` | `int` | **Required.** *Split Key Method*. Values of `SplitKeyMethod`. |
| `primeFieldSize` | `byte[]` | *Prime Field Size*, a big integer, for the methods that use one. |
| `attributes` | `Attributes` | *Attributes* of the parts. |
| `protectionStorageMasks` | `List<Integer>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifiers` | `List<Id>` | *Unique Identifier* of each part created. |

## What can go wrong

- **The threshold and the method do not agree**: with XOR every part is needed, so the threshold is the number of parts.
- **The method is not supported**: Eviden KMS (formerly Cosmian KMS) 5.30.0 has XOR alone.
- **The original key is still there**: splitting a key does not destroy it.

## Related

[Join Split Key](join-split-key.md), [Create](create.md), [Get](get.md).

<!-- /generated -->
