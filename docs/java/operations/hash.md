# Hash (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

It needs no key: the request has the data and the *Hashing Algorithm*,
in the *Cryptographic Parameters*. The same digest can be computed in
the program; this is for when it has to be made by the server's
cryptographic module.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.hash` |
| Request | `HashRequest` |
| Response | `HashResponse` |

<!-- /generated -->

## Basic example

The SHA-256 of some data, computed by the server. The algorithm goes in the
*Cryptographic Parameters*; there is no key.

```java
Item sha256 = new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item();
byte[] digest = client.send(new HashRequest()
    .cryptographicParameters(sha256)
    .data(data)).data();
System.out.println(java.util.HexFormat.of().formatHex(digest));
```

## Advanced example

The digest of a file, sent in parts. Useful when the digest has to come from
the server, for example because its cryptographic module is certified. If
not, `java.security.MessageDigest` does it without sending the file.

```java
static byte[] hashFile(Client client, Path file) throws java.io.IOException {
    Item sha256 = new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item();
    byte[] correlation = null;
    try (var in = Files.newInputStream(file)) {
        byte[] part = in.readNBytes(1 << 20);
        while (true) {
            byte[] next = in.readNBytes(1 << 20);
            boolean last = next.length == 0;
            HashResponse answer = client.send(new HashRequest()
                .cryptographicParameters(sha256)
                .data(part)
                .initIndicator(correlation == null ? true : null)
                .correlationValue(correlation)
                .finalIndicator(last ? true : null));
            if (last) {
                return answer.data();
            }
            correlation = answer.correlationValue();
            if (correlation == null) {
                throw new java.io.IOException("the server does not take data in parts");
            }
            part = next;
        }
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `cryptographicParameters` | `Item` | **Required.** *Cryptographic Parameters*: the hashing algorithm. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `OperationData` | *Data* to hash. |
| `correlationValue` | `byte[]` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `Boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `Boolean` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `byte[]` | *Data*: the digest. |
| `correlationValue` | `byte[]` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The algorithm is missing**: here it is required.
- **The data crosses the network** to be hashed: for much data, hash it in the program.

## Related

[Sign](sign.md), [MAC](mac.md).

<!-- /generated -->
