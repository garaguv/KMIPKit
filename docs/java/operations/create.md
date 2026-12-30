# Create (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The server generates a symmetric key or a *Secret Data*, stores it and
answers with its *Unique Identifier*. The key never has to leave the
server: what is used afterwards is the identifier.

The attributes say what is made (*Cryptographic Algorithm*,
*Cryptographic Length*) and what it may be used for (*Cryptographic
Usage Mask*). A key is made in the state Pre-Active, unless the request
gives an *Activation Date* that has come; it has to be Active to be used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.create` |
| Request | `CreateRequest` |
| Response | `CreateResponse` |

<!-- /generated -->

## Basic example

An AES-256 key with a name, for encrypting and decrypting. The server makes
it and answers with its identifier.

```java
Id created = client.createAesKey(256)
    .name("backups-2026")
    .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
    .send()
    .uniqueIdentifier();
System.out.println("created " + created.text());
```

The key is *Pre-Active*: it cannot be used until the program
[activates](activate.md) it.

`createAesKeyFor` and others like it say the usage by what the key is for, and
`.active()` makes it *Active* in the same request: [keys made for one
thing](../keys.md#keys-made-for-one-thing).

## Advanced example

A key that can be used at once and that never leaves the server. Its
*Activation Date* is now, so it needs no *Activate*, and *Extractable* is
false, so the server refuses every *Get* of the key. This is the full
request, with each attribute written by hand.

```java
long now = System.currentTimeMillis() / 1000;
CreateResponse made = client.create(new CreateRequest()
    .objectType(ObjectType.SYMMETRIC_KEY)
    .attributes(new Attributes()
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
        .addName("payments-2026")
        .addDateTime(Tag.ACTIVATION_DATE, now)
        .addBoolean(Tag.SENSITIVE, true)          // never in the clear
        .addBoolean(Tag.EXTRACTABLE, false)));    // and not wrapped either

Item state = client.getAttributes(made.uniqueIdentifier())
    .attribute(Tag.STATE)
    .send().attributes().first(Tag.STATE);
if (state != null && state.enumerationValue() == State.ACTIVE) {
    System.out.println(made.uniqueIdentifier().text() + " is ready to use");
}
```

With *Sensitive* true and *Extractable* true, the key can leave the server
only [wrapped with another key](get.md#advanced-example). If the clock of
the server is behind the program's, the key is *Pre-Active* until that date.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `objectType` | `int` | **Required.** *Object Type*: what to create. Values of `ObjectType`. |
| `attributes` | `Attributes` | *Attributes* of the new object (algorithm, length, usage, name...). |
| `protectionStorageMasks` | `List<Integer>` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `objectType` | `int` | *Object Type* of the object created. Values of `ObjectType`. |
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object created. |

## What can go wrong

- **The key cannot be used**: it is still Pre-Active. Send *Activate*, or give an *Activation Date* when making it.
- **An operation with the key is refused**: its *Cryptographic Usage Mask* does not allow it. The mask is given when the key is made: KMIP does not let a client change it.
- **The server refuses the algorithm or the length.** Ask it what it supports with *Query*.
- **The name is taken**: KMIP wants each *Name* to be of one object in a server.

## Related

[Activate](activate.md), [Get](get.md), [Encrypt](encrypt.md), [Create Key Pair](create-key-pair.md), [Register](register.md).

<!-- /generated -->
