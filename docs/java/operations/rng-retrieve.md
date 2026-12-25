# RNG Retrieve (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

Random data from the server's generator. To make a key, use *Create*:
it does not leave the server.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.rngRetrieve` |
| Request | `RngRetrieveRequest` |
| Response | `RngRetrieveResponse` |

<!-- /generated -->

## Basic example

32 random bytes from the generator of the server, for example for a salt.

```java
byte[] random = client.rngRetrieve(new RngRetrieveRequest().dataLength(32)).data();
System.out.println(random.length + " random bytes");
```

## Advanced example

Many random bytes, asked for in blocks: a server has a limit for each
request and may return fewer than it was asked for.

```java
static byte[] randomBytes(Client client, int wanted) {
    final int block = 4096;
    byte[] all = new byte[wanted];
    int have = 0;
    while (have < wanted) {
        byte[] some = client.rngRetrieve(new RngRetrieveRequest()
            .dataLength(Math.min(block, wanted - have))).data();
        if (some == null || some.length == 0) {
            throw new IllegalStateException("the server gave no random bytes");
        }
        int take = Math.min(some.length, wanted - have);
        System.arraycopy(some, 0, all, have, take);
        have += take;
    }
    return all;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `dataLength` | `int` | **Required.** *Data Length*: how many bytes. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `byte[]` | *Data*: the random bytes. |

## What can go wrong

- **The length is in bytes**, not in bits.

## Related

[RNG Seed](rng-seed.md), [Create](create.md).

<!-- /generated -->
