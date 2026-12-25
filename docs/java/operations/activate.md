# Activate (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

Moves an object from the state Pre-Active to Active, with its
*Activation Date* now. Only an Active key encrypts, signs or derives.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.activate` |
| Request | `ActivateRequest` |
| Response | `ActivateResponse` |

<!-- /generated -->

## Basic example

Activates a key. From then on it can be used.

```java
client.activate(key).send();
int state = client.getAttributes(key)
    .attribute(Tag.STATE)
    .send().attributes().first(Tag.STATE).enumerationValue();
System.out.println(Kmip.valueName(Tag.STATE, state));      // Active
```

The answer has only the identifier. Reading the *State* is not needed: if
the server cannot activate the key, `send` throws.

## Advanced example

Creates a key and activates it in one message. This saves an exchange with
the server, and *Undo* asks it not to leave a key nobody can use if the
second step fails.

```java
static String createActiveKey(Client client, String name) {
    try (Batch batch = client.batch()) {
        batch.onError(BatchErrorContinuationOption.UNDO);
        Receipt<CreateResponse> created = batch.add(client.createAesKey(256)
            .name(name)
            .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
            .request());
        // The object of the request before this one.
        Receipt<ActivateResponse> activated = batch.add(
            client.activate(Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)).request());

        BatchResults results = batch.send();
        results.get(activated);                   // throws if it was refused
        return results.get(created).uniqueIdentifier().text();
    }
}
```

A key can also be created with an *Activation Date*
([Create](create.md#advanced-example)), without *Activate*. A key pair is
two objects, and each one is [activated
apart](create-key-pair.md#advanced-example).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to activate. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **It is not Pre-Active**: an object is activated once, and KMIP allows it only in that state.
- **A pair is two objects**: the private and the public key are activated each on its own.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Revoke](revoke.md), [Destroy](destroy.md).

<!-- /generated -->
