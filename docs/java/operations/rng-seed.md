# RNG Seed (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The answer says how many bytes were used. A server may ignore the seed
and answer zero, which is not an error.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.rngSeed` |
| Request | `RngSeedRequest` |
| Response | `RngSeedResponse` |

<!-- /generated -->

## Basic example

Gives the generator of the server some bytes from a source of this machine,
and reads how many it used.

```java
byte[] seed = new byte[32];
new java.security.SecureRandom().nextBytes(seed);
int used = client.rngSeed(new RngSeedRequest().data(seed)).dataLength();
System.out.println("the server used " + used + " of " + seed.length + " bytes");
```

## Advanced example

Mixes in the bytes of a hardware generator before asking for random bytes,
where a rule of the organization asks for it. A server may use only part of
the seed, or none, and that is not an error: its own generator is enough.

```java
static byte[] seedAndRetrieve(Client client, byte[] fromHardware, int length) {
    byte[] left = fromHardware;
    while (left.length > 0) {
        int used = client.rngSeed(new RngSeedRequest().data(left)).dataLength();
        if (used <= 0) {
            System.out.println("the server does not take more seed");
            break;
        }
        left = Arrays.copyOfRange(left, Math.min(used, left.length), left.length);
    }
    return client.rngRetrieve(new RngRetrieveRequest().dataLength(length)).data();
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `data` | `byte[]` | **Required.** *Data*: the seed material. |

## The response

| Field | Type | What it is |
|---|---|---|
| `dataLength` | `int` | *Data Length*: how many bytes of it the server used. |

## What can go wrong

- **Zero bytes used**: the server does not take seeds from clients.

## Related

[RNG Retrieve](rng-retrieve.md).

<!-- /generated -->
